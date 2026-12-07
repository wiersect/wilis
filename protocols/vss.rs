//! Verifiable Secret Sharing (`WilisVSS`) & Proactive Share Refresh built on `WilisSplit`,
//! `WilisHash-256` blinded Merkle commitments, and a 16-round Fiat-Shamir non-interactive
//! degree-`(K-1)` polynomial consistency proof over `GF(2^8)`.
//!
//! - **Public Share & Dealer Verification:** Each share carries a blinded 256-bit nonce,
//!   masking polynomial evaluations, and a Merkle inclusion proof against the dealer's public
//!   [`VssCommitment`]. In addition to Merkle membership, [`vss_verify_share`] verifies 16
//!   Fiat-Shamir random linear combinations `Z_t(x) = R_t(x) + alpha_t * P(x)` of degree
//!   `<= K - 1` over `GF(2^8)` (`255^-16 < 2^-127.9` soundness error against a malicious dealer,
//!   and information-theoretically zero-knowledge against `< K` colluding shareholders).
//! - **Proactive Share Refresh:** Adds a fresh random zero-intercept polynomial `g(x)` with
//!   `g(0) = 0` to every share, invalidating any previously leaked epoch shares while preserving
//!   the exact underlying secret!

use crate::core::constants::HASH_BYTES;
use crate::error::{Result, WilisError};
use crate::hash::WilisHash;
use crate::split::gf256::{gf_add, gf_inv, gf_mul};
use crate::split::{combine_shares, split_secret, Share};
use crate::utils::constant_time::ct_eq;
use crate::utils::random::fill_random;
use crate::utils::zeroize::zeroize_bytes;
use crate::xof::WilisXof;

/// Number of independent Fiat-Shamir `GF(2^8) \ {0}` linear-combination rounds (`255^-16 < 2^-127.9`).
pub const VSS_PROOF_ROUNDS: usize = 16;

/// Public dealer commitment binding all issued VSS shares AND proving degree-`(K-1)` consistency
/// without leaking any share or secret information.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VssCommitment {
    pub epoch: u32,
    pub total: u8,
    pub threshold: u8,
    pub secret_len: u32,
    pub merkle_root: [u8; HASH_BYTES],
    /// `VSS_PROOF_ROUNDS * threshold * secret_len` bytes representing the `K` Lagrange basis
    /// values at `x = 1..=K` of each degree-`<= (K-1)` response polynomial `Z_t(x)`.
    pub poly_responses: Vec<u8>,
}

/// A verifiable Shamir share carrying its blinding salt, masking polynomial evaluations,
/// and Merkle proof against [`VssCommitment`].
#[derive(Clone)]
pub struct VssShare {
    pub share: Share,
    pub blinding: [u8; HASH_BYTES],
    /// `VSS_PROOF_ROUNDS * secret_len` bytes holding `R_t(share.index)` for each proof round.
    pub mask_evals: Vec<u8>,
    pub proof: Vec<([u8; HASH_BYTES], bool)>,
}

impl Drop for VssShare {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.blinding);
        zeroize_bytes(&mut self.mask_evals);
    }
}

/// Computes the `K` Lagrange basis weights `L_1(target_x), ..., L_K(target_x)` in `GF(2^8)`
/// for canonical interpolation nodes `1, 2, ..., K`.
fn lagrange_weights_at(k: u8, target_x: u8) -> Vec<u8> {
    let mut weights = Vec::with_capacity(k as usize);
    for m in 1..=k {
        let mut num = 1u8;
        let mut den = 1u8;
        for r in 1..=k {
            if r != m {
                num = gf_mul(num, gf_add(target_x, r));
                den = gf_mul(den, gf_add(m, r));
            }
        }
        weights.push(gf_mul(num, gf_inv(den)));
    }
    weights
}

/// Derives `VSS_PROOF_ROUNDS` nonzero Fiat-Shamir challenges `alpha_t in GF(2^8) \ {0}`
/// bound to the dealer's public commitment parameters and Merkle root.
fn derive_vss_challenges(
    epoch: u32,
    total: u8,
    threshold: u8,
    secret_len: u32,
    merkle_root: &[u8; HASH_BYTES],
) -> [u8; VSS_PROOF_ROUNDS] {
    let mut xof = WilisXof::new(b"WVSS_FS_V2");
    xof.absorb(&epoch.to_le_bytes());
    xof.absorb(&[total, threshold]);
    xof.absorb(&secret_len.to_le_bytes());
    xof.absorb(merkle_root);

    let mut alphas = [0u8; VSS_PROOF_ROUNDS];
    let mut idx = 0usize;
    let mut buf = [0u8; 32];
    while idx < VSS_PROOF_ROUNDS {
        xof.squeeze(&mut buf);
        for &b in &buf {
            if b != 0 {
                alphas[idx] = b;
                idx += 1;
                if idx == VSS_PROOF_ROUNDS {
                    break;
                }
            }
        }
    }
    alphas
}

fn commit_share_leaf(
    epoch: u32,
    share: &Share,
    blinding: &[u8; HASH_BYTES],
    mask_evals: &[u8],
) -> [u8; HASH_BYTES] {
    let mut raw = share.to_bytes();
    let mut h = WilisHash::new();
    h.update(b"WVSS_LF2");
    h.update(&epoch.to_le_bytes());
    h.update(blinding);
    h.update(&(raw.len() as u64).to_le_bytes());
    h.update(&raw);
    h.update(&(mask_evals.len() as u64).to_le_bytes());
    h.update(mask_evals);
    zeroize_bytes(&mut raw);
    h.finalize()
}

fn hash_vss_pair(level: u32, left: &[u8; HASH_BYTES], right: &[u8; HASH_BYTES]) -> [u8; HASH_BYTES] {
    let mut h = WilisHash::new();
    h.update(b"WVSS_ND1");
    h.update(&level.to_le_bytes());
    h.update(left);
    h.update(right);
    h.finalize()
}

fn build_vss_bundle(epoch: u32, shares: Vec<Share>) -> Result<(VssCommitment, Vec<VssShare>)> {
    if shares.is_empty() {
        return Err(WilisError::InvalidParameters("VSS share list must not be empty".into()));
    }
    let n = shares.len();
    let threshold = shares[0].threshold;
    let total = shares[0].total;
    if threshold < 1 || total < threshold || n != total as usize {
        return Err(WilisError::InvalidParameters(
            "invalid VSS threshold/total parameters".into(),
        ));
    }
    let secret_len = shares[0].data.len();
    let secret_len_u32 = u32::try_from(secret_len)
        .map_err(|_| WilisError::InvalidParameters("VSS secret length exceeds u32".into()))?;
    for (i, s) in shares.iter().enumerate() {
        if s.index != (i + 1) as u8
            || s.threshold != threshold
            || s.total != total
            || s.data.len() != secret_len
        {
            return Err(WilisError::InvalidParameters(
                "inconsistent share metadata in VSS bundle".into(),
            ));
        }
    }

    let k = threshold as usize;
    // Verify all N shares lie on the exact degree-<= (K-1) polynomial defined by shares[0..K]
    for (i, share_i) in shares.iter().enumerate().skip(k) {
        let w = lagrange_weights_at(threshold, (i + 1) as u8);
        for pos in 0..secret_len {
            let mut expected = 0u8;
            for (m, &wm) in w.iter().enumerate() {
                expected = gf_add(expected, gf_mul(shares[m].data[pos], wm));
            }
            if expected != share_i.data[pos] {
                return Err(WilisError::InvalidParameters(
                    "VSS shares do not lie on a single degree-(K-1) polynomial".into(),
                ));
            }
        }
    }

    let mut blindings = vec![[0u8; HASH_BYTES]; n];
    for b in &mut blindings {
        fill_random(b)?;
    }

    // Sample VSS_PROOF_ROUNDS independent random degree-<= (K-1) masking polynomials R_t(x)
    // represented by their K uniform random values at x = 1..=K (information-theoretically hiding P(0))
    let poly_len = VSS_PROOF_ROUNDS * k * secret_len;
    let mut mask_basis = vec![0u8; poly_len];
    if let Err(e) = fill_random(&mut mask_basis) {
        for b in &mut blindings {
            zeroize_bytes(b);
        }
        return Err(e);
    }

    // Evaluate R_t(x_i) for every shareholder i in 1..=N
    let mut all_mask_evals: Vec<Vec<u8>> = Vec::with_capacity(n);
    for i in 0..n {
        let mut evals = vec![0u8; VSS_PROOF_ROUNDS * secret_len];
        if i < k {
            for t in 0..VSS_PROOF_ROUNDS {
                let src = (t * k + i) * secret_len;
                let dst = t * secret_len;
                evals[dst..dst + secret_len].copy_from_slice(&mask_basis[src..src + secret_len]);
            }
        } else {
            let w = lagrange_weights_at(threshold, (i + 1) as u8);
            for t in 0..VSS_PROOF_ROUNDS {
                let dst = t * secret_len;
                for pos in 0..secret_len {
                    let mut v = 0u8;
                    for (m, &wm) in w.iter().enumerate() {
                        v = gf_add(v, gf_mul(mask_basis[(t * k + m) * secret_len + pos], wm));
                    }
                    evals[dst + pos] = v;
                }
            }
        }
        all_mask_evals.push(evals);
    }

    let leaves: Vec<[u8; HASH_BYTES]> = shares
        .iter()
        .zip(blindings.iter())
        .zip(all_mask_evals.iter())
        .map(|((s, b), m)| commit_share_leaf(epoch, s, b, m))
        .collect();

    // Build full binary tree levels to extract per-share Merkle proofs
    let mut levels: Vec<Vec<[u8; HASH_BYTES]>> = vec![leaves];
    let mut lvl: u32 = 0;
    while levels.last().unwrap().len() > 1 {
        let prev = levels.last().unwrap();
        let mut next = Vec::with_capacity(prev.len().div_ceil(2));
        let mut i = 0;
        while i < prev.len() {
            if i + 1 < prev.len() {
                next.push(hash_vss_pair(lvl, &prev[i], &prev[i + 1]));
            } else {
                next.push(prev[i]);
            }
            i += 2;
        }
        levels.push(next);
        lvl += 1;
    }

    let merkle_root = levels.last().unwrap()[0];
    let alphas = derive_vss_challenges(epoch, total, threshold, secret_len_u32, &merkle_root);

    // Public Fiat-Shamir response polynomials: Z_t(m) = R_t(m) + alpha_t * P(m) for m in 1..=K
    let mut poly_responses = vec![0u8; poly_len];
    for (t, &alpha) in alphas.iter().enumerate() {
        for m in 0..k {
            let base = (t * k + m) * secret_len;
            for pos in 0..secret_len {
                poly_responses[base + pos] =
                    gf_add(mask_basis[base + pos], gf_mul(alpha, shares[m].data[pos]));
            }
        }
    }
    zeroize_bytes(&mut mask_basis);

    let mut out_shares = Vec::with_capacity(n);
    for (orig_idx, ((share, blinding), mask_evals)) in shares
        .into_iter()
        .zip(blindings.into_iter())
        .zip(all_mask_evals.into_iter())
        .enumerate()
    {
        let mut proof = Vec::new();
        let mut idx = orig_idx;
        for level in levels.iter().take(levels.len() - 1) {
            if (idx & 1) == 0 {
                if idx + 1 < level.len() {
                    proof.push((level[idx + 1], true));
                }
            } else {
                proof.push((level[idx - 1], false));
            }
            idx >>= 1;
        }
        out_shares.push(VssShare {
            share,
            blinding,
            mask_evals,
            proof,
        });
    }

    Ok((
        VssCommitment {
            epoch,
            total,
            threshold,
            secret_len: secret_len_u32,
            merkle_root,
            poly_responses,
        },
        out_shares,
    ))
}

/// Splits `secret` into `total` verifiable shares requiring `threshold` shares to reconstruct.
pub fn vss_split(secret: &[u8], total: u8, threshold: u8) -> Result<(VssCommitment, Vec<VssShare>)> {
    let shares = split_secret(secret, total, threshold)?;
    build_vss_bundle(0, shares)
}

/// Verifies BOTH Merkle commitment inclusion AND the 16-round Fiat-Shamir degree-`(K-1)`
/// polynomial consistency proof for a single [`VssShare`] against [`VssCommitment`],
/// without revealing the share or reconstructing the secret.
pub fn vss_verify_share(commitment: &VssCommitment, vss_share: &VssShare) -> bool {
    let secret_len = commitment.secret_len as usize;
    let k = commitment.threshold as usize;
    if commitment.threshold < 1
        || commitment.total < commitment.threshold
        || vss_share.share.total != commitment.total
        || vss_share.share.threshold != commitment.threshold
        || vss_share.share.index == 0
        || vss_share.share.index > commitment.total
        || vss_share.share.data.len() != secret_len
    {
        return false;
    }
    let expected_mask_len = match VSS_PROOF_ROUNDS.checked_mul(secret_len) {
        Some(v) => v,
        None => return false,
    };
    let expected_poly_len = match expected_mask_len.checked_mul(k) {
        Some(v) => v,
        None => return false,
    };
    if vss_share.mask_evals.len() != expected_mask_len
        || commitment.poly_responses.len() != expected_poly_len
    {
        return false;
    }

    // 1. Verify Merkle membership of (epoch, share, blinding, mask_evals)
    let mut cur = commit_share_leaf(
        commitment.epoch,
        &vss_share.share,
        &vss_share.blinding,
        &vss_share.mask_evals,
    );
    let mut idx = (vss_share.share.index - 1) as usize;
    let mut level_len = commitment.total as usize;
    let mut lvl: u32 = 0;
    let mut iter = vss_share.proof.iter();

    while level_len > 1 {
        if (idx & 1) == 0 {
            if idx + 1 < level_len {
                let Some(&(sib, is_right)) = iter.next() else { return false };
                if !is_right {
                    return false;
                }
                cur = hash_vss_pair(lvl, &cur, &sib);
            }
        } else {
            let Some(&(sib, is_right)) = iter.next() else { return false };
            if is_right {
                return false;
            }
            cur = hash_vss_pair(lvl, &sib, &cur);
        }
        idx >>= 1;
        level_len = level_len.div_ceil(2);
        lvl += 1;
    }
    if iter.next().is_some() || !ct_eq(&cur, &commitment.merkle_root) {
        return false;
    }

    // 2. Verify 16-round Fiat-Shamir degree-<= (K-1) polynomial consistency in constant time:
    //    Z_t(x_i) == R_t(x_i) + alpha_t * y_i  in GF(2^8)
    let alphas = derive_vss_challenges(
        commitment.epoch,
        commitment.total,
        commitment.threshold,
        commitment.secret_len,
        &commitment.merkle_root,
    );
    let weights = lagrange_weights_at(commitment.threshold, vss_share.share.index);
    let mut diff: u8 = 0;
    for (t, &alpha) in alphas.iter().enumerate() {
        let mask_off = t * secret_len;
        for pos in 0..secret_len {
            let mut z_eval = 0u8;
            for (m, &wm) in weights.iter().enumerate() {
                let z_tm = commitment.poly_responses[(t * k + m) * secret_len + pos];
                z_eval = gf_add(z_eval, gf_mul(z_tm, wm));
            }
            let expected = gf_add(
                vss_share.mask_evals[mask_off + pos],
                gf_mul(alpha, vss_share.share.data[pos]),
            );
            diff |= z_eval ^ expected;
        }
    }
    core::hint::black_box(diff) == 0
}

/// Reconstructs the secret after verifying every supplied [`VssShare`] against `commitment`.
pub fn vss_combine(commitment: &VssCommitment, shares: &[VssShare]) -> Result<Vec<u8>> {
    if shares.len() < commitment.threshold as usize {
        return Err(WilisError::InvalidParameters(format!(
            "need at least {} verified VSS shares to reconstruct",
            commitment.threshold
        )));
    }
    for s in shares {
        if !vss_verify_share(commitment, s) {
            return Err(WilisError::AuthenticationFailed);
        }
    }
    let mut raw: Vec<Share> = shares.iter().map(|s| s.share.clone()).collect();
    let res = combine_shares(&raw);
    for s in &mut raw {
        zeroize_bytes(&mut s.data);
    }
    res
}

/// Proactively refreshes a full set of `N` shares by adding a random degree-`(K-1)` polynomial
/// `g(x)` with `g(0) = 0` in `GF(2^8)`, advancing `epoch + 1` and invalidating old epoch shares
/// while keeping the exact same underlying secret!
pub fn vss_proactive_refresh(
    commitment: &VssCommitment,
    all_shares: &[VssShare],
) -> Result<(VssCommitment, Vec<VssShare>)> {
    if commitment.threshold < 2
        || commitment.total < commitment.threshold
        || all_shares.is_empty()
        || all_shares.len() != commitment.total as usize
    {
        return Err(WilisError::InvalidParameters(
            "proactive refresh requires valid threshold >= 2 and all N shares".into(),
        ));
    }
    for (i, s) in all_shares.iter().enumerate() {
        if s.share.index != (i + 1) as u8 || !vss_verify_share(commitment, s) {
            return Err(WilisError::AuthenticationFailed);
        }
    }
    let new_epoch = commitment
        .epoch
        .checked_add(1)
        .ok_or_else(|| WilisError::InvalidParameters("VSS epoch overflow".into()))?;
    let secret_len = all_shares[0].share.data.len();
    let degree = (commitment.threshold - 1) as usize;

    let mut delta_coeffs = vec![0u8; secret_len * degree];
    fill_random(&mut delta_coeffs)?;

    let mut refreshed = Vec::with_capacity(all_shares.len());
    for s in all_shares {
        let x = s.share.index;
        let mut new_data = Vec::with_capacity(secret_len);
        for pos in 0..secret_len {
            // Evaluate g(x) = c_1*x + c_2*x^2 + ... + c_{k-1}*x^{k-1} (strictly g(0) = 0!)
            let mut g_val = 0u8;
            let base = pos * degree;
            for c_idx in (0..degree).rev() {
                g_val = gf_add(gf_mul(g_val, x), delta_coeffs[base + c_idx]);
            }
            g_val = gf_mul(g_val, x);
            new_data.push(gf_add(s.share.data[pos], g_val));
        }
        refreshed.push(Share {
            index: s.share.index,
            threshold: s.share.threshold,
            total: s.share.total,
            commitment: s.share.commitment,
            data: new_data,
        });
    }
    zeroize_bytes(&mut delta_coeffs);
    build_vss_bundle(new_epoch, refreshed)
}

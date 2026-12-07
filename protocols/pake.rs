//! Post-Quantum Balanced Password-Authenticated Key Exchange (`WilisPAKE`).
//!
//! Allows two peers sharing only a human password to derive a high-entropy 256-bit
//! post-quantum session key without sending the password over the wire and without
//! leaking offline dictionary-attack distinguishers:
//! 1. Initiator generates an ephemeral `WilisKEM` keypair `(sk, pk)` and maps every
//!    coefficient `c in [0, q-1]` (`q = 7681`) via exact rejection-sampled uniform `u32`
//!    representative smearing (`u = c + k * q < 2^32`) into a headerless 3,104-byte
//!    uniform bitstring (`rho: 32B || 768 * u32 LE`), XOR-masked under `WilisKDF` + `WilisXOF`.
//! 2. Responder unmasks `masked_pk` and reduces every `u32` word modulo `q = 7681` in
//!    constant time via division-free Barrett reduction (never failing on a wrong password
//!    and exposing zero passive or timing oracle), encapsulates `(kem_ct, pq_ss)`, derives
//!    `(session_key, confirm_r, confirm_i)`, and sends `(kem_ct, confirm_r)`.
//! 3. Initiator decapsulates `kem_ct`, verifies `confirm_r` in constant time, and emits
//!    `confirm_i` — strictly limiting any active MITM to 1 online guess per handshake!

use crate::core::constants::{KEY_BYTES, SALT_BYTES, TAG_BYTES};
use crate::error::{Result, WilisError};
use crate::kdf::{derive_key, KdfParams};
use crate::kem::poly::{Poly, KEM_K, KEM_N, KEM_Q};
use crate::kem::{
    decapsulate, encapsulate, keygen, KemCiphertext, KemPublicKey, KemSecretKey, KEM_CT_BYTES,
};
use crate::mac::mac;
use crate::utils::random::{fill_random, generate_salt};
use crate::utils::zeroize::{zeroize_bytes, SecretKey};
use crate::xof::WilisXof;

/// Exact byte length of a headerless uniform-representative masked PAKE public key
/// (`32` bytes `rho` + `3 * 256` uniform `u32` representatives = `3,104` bytes).
pub const PAKE_MASKED_PK_BYTES: usize = 32 + KEM_K * KEM_N * 4;

/// `ceil(2^32 / 7681) = 559,168` (`559,168 * 7681 = 4,294,969,408 = 2^32 + 2112`).
const PAKE_Q_QUOT: u32 = ((1u64 << 32) / (KEM_Q as u64)) as u32 + 1;

/// Largest multiple of `PAKE_Q_QUOT` fitting in `u32` for unbiased rejection sampling of `k`.
const PAKE_K_LIMIT: u32 = (u32::MAX / PAKE_Q_QUOT) * PAKE_Q_QUOT;

/// Exact 45-bit Barrett multiplier `floor(2^45 / 7681) = 4,580,702,003` valid for ALL `u: u32`.
const BARRETT_PAKE_M45: u128 = (1u128 << 45) / (KEM_Q as u128);

/// Branchless, division-free constant-time modular reduction `u mod 7681` exact for all `u: u32`.
#[inline(always)]
fn ct_mod_q_u32(u: u32) -> u16 {
    let q = KEM_Q as u32;
    let q_hat = (((u as u128) * BARRETT_PAKE_M45) >> 45) as u32;
    let r = u - q_hat * q; // Guaranteed 0 <= r < 2*q for every u in 0..=u32::MAX
    let diff = r.wrapping_sub(q);
    let borrow = core::hint::black_box(0u32.wrapping_sub(diff >> 31));
    ((r & borrow) | (diff & !borrow)) as u16
}

/// Encodes `(rho, t)` into `3,104` bytes computationally indistinguishable from uniform random bytes
/// via exact rejection sampling (`u = c + k * q < 2^32`; accepts on first keypair with `99.962%` prob).
/// Returns `Ok(None)` if any coefficient lands in the `2112`-value overflow tail (caller retries `keygen`).
fn encode_uniform_pk_representative(pk: &KemPublicKey) -> Result<Option<Vec<u8>>> {
    let mut out = Vec::with_capacity(PAKE_MASKED_PK_BYTES);
    out.extend_from_slice(&pk.rho);

    let mut rnd_buf = [0u8; 64];
    let mut rpos = rnd_buf.len();

    for poly in &pk.t {
        for &c in &poly.coeffs {
            let k = loop {
                if rpos + 4 > rnd_buf.len() {
                    fill_random(&mut rnd_buf)?;
                    rpos = 0;
                }
                let raw = u32::from_le_bytes(rnd_buf[rpos..rpos + 4].try_into().expect("4 bytes"));
                rpos += 4;
                if raw < PAKE_K_LIMIT {
                    break raw % PAKE_Q_QUOT;
                }
            };
            let lifted = (c as u64) + (k as u64) * (KEM_Q as u64);
            if lifted >= (1u64 << 32) {
                zeroize_bytes(&mut rnd_buf);
                zeroize_bytes(&mut out);
                return Ok(None);
            }
            out.extend_from_slice(&(lifted as u32).to_le_bytes());
        }
    }
    zeroize_bytes(&mut rnd_buf);
    Ok(Some(out))
}

/// Infallibly decodes any `3,104`-byte unmasked buffer into a canonical `KemPublicKey`
/// in constant time (zero password-dependent error branches or timing side channels).
fn decode_uniform_pk_representative(raw: &[u8]) -> KemPublicKey {
    let mut rho = [0u8; 32];
    rho.copy_from_slice(&raw[0..32]);
    let mut t = [Poly::zero(), Poly::zero(), Poly::zero()];
    let mut pos = 32;
    for poly in &mut t {
        for coeff in &mut poly.coeffs {
            let u = u32::from_le_bytes(raw[pos..pos + 4].try_into().expect("4 bytes"));
            *coeff = ct_mod_q_u32(u);
            pos += 4;
        }
    }
    KemPublicKey { rho, t }
}

/// PAKE Message 1 sent by initiator (contains random salt + headerless uniform password-masked PK).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PakeClientHello {
    pub salt: [u8; SALT_BYTES],
    pub kdf_params: KdfParams,
    pub masked_pk: Vec<u8>,
}

/// PAKE Message 2 sent by responder (encapsulated KEM ciphertext + responder key-confirmation MAC).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PakeServerHello {
    pub kem_ct: KemCiphertext,
    pub server_confirm: [u8; TAG_BYTES],
}

/// PAKE Message 3 sent by initiator (initiator key-confirmation MAC).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PakeClientFinish {
    pub client_confirm: [u8; TAG_BYTES],
}

/// Initiator state held between Message 1 and Message 2 (auto-zeroizes on drop).
pub struct PakeClientState {
    sk: KemSecretKey,
    pw_key: SecretKey,
    salt: [u8; SALT_BYTES],
    masked_pk: Vec<u8>,
    context: Vec<u8>,
}

/// Responder state held between Message 2 and Message 3 (auto-zeroizes on drop).
pub struct PakeServerState {
    expected_client_confirm: [u8; TAG_BYTES],
    session_key: SecretKey,
}

impl Drop for PakeServerState {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.expected_client_confirm);
    }
}

fn derive_pk_mask(pw_key: &[u8; KEY_BYTES], salt: &[u8; SALT_BYTES], context: &[u8]) -> Vec<u8> {
    let mut xof = WilisXof::new(b"WPAKE_MASK_V2");
    xof.absorb(pw_key);
    xof.absorb(salt);
    xof.absorb(&(context.len() as u64).to_le_bytes());
    xof.absorb(context);
    xof.squeeze_vec(PAKE_MASKED_PK_BYTES)
}

fn derive_pake_keys(
    pw_key: &[u8; KEY_BYTES],
    pq_ss: &[u8; KEY_BYTES],
    salt: &[u8; SALT_BYTES],
    masked_pk: &[u8],
    kem_ct_bytes: &[u8],
    context: &[u8],
) -> (SecretKey, [u8; TAG_BYTES], [u8; TAG_BYTES]) {
    let mut xof = WilisXof::new(b"WPAKE_KEY_V2");
    xof.absorb(pw_key);
    xof.absorb(pq_ss);
    xof.absorb(salt);
    xof.absorb(masked_pk);
    xof.absorb(kem_ct_bytes);
    xof.absorb(&(context.len() as u64).to_le_bytes());
    xof.absorb(context);

    let mut mat = [0u8; KEY_BYTES * 3];
    xof.squeeze(&mut mat);
    let mut sess = [0u8; KEY_BYTES];
    let mut k_srv = [0u8; KEY_BYTES];
    let mut k_cli = [0u8; KEY_BYTES];
    sess.copy_from_slice(&mat[0..32]);
    k_srv.copy_from_slice(&mat[32..64]);
    k_cli.copy_from_slice(&mat[64..96]);
    zeroize_bytes(&mut mat);

    let srv_confirm = mac(&k_srv, b"WPAKE_SRV_OK_V2");
    let cli_confirm = mac(&k_cli, b"WPAKE_CLI_OK_V2");
    zeroize_bytes(&mut k_srv);
    zeroize_bytes(&mut k_cli);

    let session_key = SecretKey::from_bytes(sess);
    zeroize_bytes(&mut sess);
    (session_key, srv_confirm, cli_confirm)
}

/// Step 1 (Client): Generates a headerless uniform-representative masked ephemeral `WilisKEM`
/// public key (`3,104` bytes) from `password` with zero passive offline distinguisher.
pub fn pake_client_start(
    password: &[u8],
    context: &[u8],
    kdf_params: KdfParams,
) -> Result<(PakeClientState, PakeClientHello)> {
    let salt = generate_salt()?;
    let pw_key = derive_key(password, &salt, kdf_params)?;

    let (sk, mut raw_pk) = loop {
        let (sk_cand, pk_cand) = keygen()?;
        if let Some(encoded) = encode_uniform_pk_representative(&pk_cand)? {
            break (sk_cand, encoded);
        }
    };

    let mut mask = derive_pk_mask(pw_key.as_bytes(), &salt, context);
    let mut masked_pk = vec![0u8; PAKE_MASKED_PK_BYTES];
    for i in 0..PAKE_MASKED_PK_BYTES {
        masked_pk[i] = raw_pk[i] ^ mask[i];
    }
    zeroize_bytes(&mut raw_pk);
    zeroize_bytes(&mut mask);

    let hello = PakeClientHello {
        salt,
        kdf_params,
        masked_pk: masked_pk.clone(),
    };
    let state = PakeClientState {
        sk,
        pw_key,
        salt,
        masked_pk,
        context: context.to_vec(),
    };
    Ok((state, hello))
}

/// Step 2 (Server): Unmasks client PK in constant time using `password` (never early-aborting
/// on a wrong password), encapsulates a PQ secret, and computes the responder confirmation tag.
pub fn pake_server_respond(
    password: &[u8],
    context: &[u8],
    hello: &PakeClientHello,
) -> Result<(PakeServerState, PakeServerHello)> {
    if hello.masked_pk.len() != PAKE_MASKED_PK_BYTES {
        return Err(WilisError::InvalidFormat(format!(
            "invalid PAKE masked_pk length (expected {PAKE_MASKED_PK_BYTES} bytes)"
        )));
    }
    hello.kdf_params.validate()?;
    let pw_key = derive_key(password, &hello.salt, hello.kdf_params)?;
    let mut mask = derive_pk_mask(pw_key.as_bytes(), &hello.salt, context);
    let mut unmasked = vec![0u8; PAKE_MASKED_PK_BYTES];
    for i in 0..PAKE_MASKED_PK_BYTES {
        unmasked[i] = hello.masked_pk[i] ^ mask[i];
    }
    zeroize_bytes(&mut mask);

    let pk = decode_uniform_pk_representative(&unmasked);
    zeroize_bytes(&mut unmasked);

    let (kem_ct, pq_ss) = encapsulate(&pk)?;
    let kem_ct_bytes = kem_ct.to_bytes();
    let (session_key, server_confirm, expected_client_confirm) = derive_pake_keys(
        pw_key.as_bytes(),
        pq_ss.as_bytes(),
        &hello.salt,
        &hello.masked_pk,
        &kem_ct_bytes,
        context,
    );

    let state = PakeServerState {
        expected_client_confirm,
        session_key,
    };
    let resp = PakeServerHello {
        kem_ct,
        server_confirm,
    };
    Ok((state, resp))
}

/// Step 3 (Client): Decapsulates server ciphertext, verifies `server_confirm`, and returns `(session_key, finish)`.
pub fn pake_client_finish(
    state: PakeClientState,
    resp: &PakeServerHello,
) -> Result<(SecretKey, PakeClientFinish)> {
    let pq_ss = decapsulate(&state.sk, &resp.kem_ct);
    let kem_ct_bytes = resp.kem_ct.to_bytes();
    if kem_ct_bytes.len() != KEM_CT_BYTES {
        return Err(WilisError::InvalidFormat("invalid KEM ciphertext".into()));
    }
    let (session_key, expected_srv, client_confirm) = derive_pake_keys(
        state.pw_key.as_bytes(),
        pq_ss.as_bytes(),
        &state.salt,
        &state.masked_pk,
        &kem_ct_bytes,
        &state.context,
    );

    // Constant-time verification of server key confirmation
    if !crate::utils::constant_time::ct_eq(&expected_srv, &resp.server_confirm) {
        return Err(WilisError::AuthenticationFailed);
    }

    Ok((session_key, PakeClientFinish { client_confirm }))
}

/// Step 4 (Server): Verifies `client_confirm` in constant time and releases the mutual 256-bit `SecretKey`.
pub fn pake_server_finish(
    state: PakeServerState,
    finish: &PakeClientFinish,
) -> Result<SecretKey> {
    if !crate::utils::constant_time::ct_eq(&state.expected_client_confirm, &finish.client_confirm) {
        return Err(WilisError::AuthenticationFailed);
    }
    Ok(state.session_key.clone())
}

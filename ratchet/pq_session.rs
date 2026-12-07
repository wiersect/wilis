//! Post-Quantum Authenticated Key Exchange (`WilisHandshake` — `WilisKEM` + `WilisSign`)
//! and Hybrid Post-Compromise-Secure Messaging Ratchet (`PqRatchetSession`).
//!
//! Combines:
//! - **Mutual Post-Quantum Authentication (`WHSH` v1):** Initiator encapsulates a fresh
//!   `WilisKEM` secret to the responder's public key and signs the full handshake transcript
//!   (binding context, responder public key, KEM ciphertext, and initiator's ephemeral ratchet
//!   public key) with `WilisSign`.
//! - **Forward Secrecy (per-message):** Each epoch runs a full `RatchetSession` (`WRAT` v1).
//! - **Post-Compromise Security / Break-In Recovery (`WPRK` v1):** Any peer can trigger a
//!   `WilisKEM` ratchet rekey that mixes fresh post-quantum entropy into the session root key
//!   and advertises a freshly generated ephemeral `KemPublicKey`. After one full round-trip,
//!   even an adversary who previously compromised the entire session state cannot derive new keys.

use crate::core::constants::{DOMAIN_RATCHET, HASH_BYTES, KEY_BYTES, TAG_BYTES};
use crate::error::{Result, WilisError};
use crate::hash::WilisHash;
use crate::kem::{
    decapsulate, encapsulate, keygen, KemCiphertext, KemPublicKey, KemSecretKey, KEM_CT_BYTES,
    KEM_PK_BYTES, KEM_SK_BYTES,
};
use crate::mac::{mac, verify_mac};
use crate::ratchet::session::{RatchetPacket, RatchetSession};
use crate::sign::{Signature, SigningKey, VerifyingKey};
use crate::utils::zeroize::zeroize_bytes;
use crate::xof::WilisXof;

const HANDSHAKE_MAGIC: [u8; 4] = *b"WHSH";
const HANDSHAKE_VERSION: u8 = 1;

const PQ_MSG_MAGIC: [u8; 4] = *b"WRP2";
const PQ_MSG_VERSION: u8 = 1;

const PQ_REKEY_MAGIC: [u8; 4] = *b"WPRK";
const PQ_REKEY_VERSION: u8 = 1;

/// Exact serialized size of a `WPRK` v1 post-quantum rekey packet (`2997` bytes).
pub const PQ_REKEY_BYTES: usize = 4 + 1 + 8 + KEM_CT_BYTES + KEM_PK_BYTES + TAG_BYTES;

/// Authenticated post-quantum handshake initiation message (`WHSH` v1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandshakeInit {
    pub kem_ct: KemCiphertext,
    pub initiator_next_pk: KemPublicKey,
    pub signature: Signature,
}

impl HandshakeInit {
    /// Serializes the handshake packet into canonical `WHSH` v1 binary format.
    pub fn to_bytes(&self) -> Vec<u8> {
        let sig_bytes = self.signature.to_bytes();
        let mut out = Vec::with_capacity(4 + 1 + KEM_CT_BYTES + KEM_PK_BYTES + 4 + sig_bytes.len());
        out.extend_from_slice(&HANDSHAKE_MAGIC);
        out.push(HANDSHAKE_VERSION);
        out.extend_from_slice(&self.kem_ct.to_bytes());
        out.extend_from_slice(&self.initiator_next_pk.to_bytes());
        out.extend_from_slice(&(sig_bytes.len() as u32).to_le_bytes());
        out.extend_from_slice(&sig_bytes);
        out
    }

    /// Parses a canonical `WHSH` v1 handshake message.
    pub fn from_bytes(data: &[u8]) -> Result<Self> {
        let fixed = 4 + 1 + KEM_CT_BYTES + KEM_PK_BYTES + 4;
        if data.len() < fixed || data[0..4] != HANDSHAKE_MAGIC || data[4] != HANDSHAKE_VERSION {
            return Err(WilisError::InvalidFormat(
                "invalid or truncated WilisHandshake (WHSH) packet".into(),
            ));
        }
        let mut pos = 5;
        let kem_ct = KemCiphertext::from_bytes(&data[pos..pos + KEM_CT_BYTES])?;
        pos += KEM_CT_BYTES;
        let initiator_next_pk = KemPublicKey::from_bytes(&data[pos..pos + KEM_PK_BYTES])?;
        pos += KEM_PK_BYTES;
        let sig_len = u32::from_le_bytes(data[pos..pos + 4].try_into().expect("4 bytes")) as usize;
        pos += 4;
        if sig_len == 0 || sig_len > 4096 || data.len() - pos != sig_len {
            return Err(WilisError::InvalidFormat(
                "invalid or non-canonical signature length in WHSH packet".into(),
            ));
        }
        let signature = Signature::from_bytes(&data[pos..pos + sig_len])?;
        Ok(Self {
            kem_ct,
            initiator_next_pk,
            signature,
        })
    }
}

/// Authenticated post-quantum ratchet message packet carrying its PCS epoch (`WRP2` v1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PqMessagePacket {
    pub epoch: u64,
    pub inner: RatchetPacket,
}

impl PqMessagePacket {
    /// Serializes the packet into canonical `WRP2` v1 binary bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        let inner_bytes = self.inner.to_bytes();
        let mut out = Vec::with_capacity(4 + 1 + 8 + inner_bytes.len());
        out.extend_from_slice(&PQ_MSG_MAGIC);
        out.push(PQ_MSG_VERSION);
        out.extend_from_slice(&self.epoch.to_le_bytes());
        out.extend_from_slice(&inner_bytes);
        out
    }

    /// Parses a canonical `WRP2` v1 message packet.
    pub fn from_bytes(data: &[u8]) -> Result<Self> {
        if data.len() < 13 || data[0..4] != PQ_MSG_MAGIC || data[4] != PQ_MSG_VERSION {
            return Err(WilisError::InvalidFormat(
                "invalid or truncated PqMessagePacket (WRP2)".into(),
            ));
        }
        let epoch = u64::from_le_bytes(data[5..13].try_into().expect("8 bytes"));
        let inner = RatchetPacket::from_bytes(&data[13..])?;
        Ok(Self { epoch, inner })
    }
}

/// Authenticated post-quantum KEM rekey packet advancing a session to `new_epoch` (`WPRK` v1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PqRekeyPacket {
    pub new_epoch: u64,
    pub kem_ct: KemCiphertext,
    pub next_kem_pk: KemPublicKey,
    pub mac_tag: [u8; TAG_BYTES],
}

impl PqRekeyPacket {
    /// Serializes the rekey packet into canonical `WPRK` v1 bytes (`2997` bytes).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(PQ_REKEY_BYTES);
        out.extend_from_slice(&PQ_REKEY_MAGIC);
        out.push(PQ_REKEY_VERSION);
        out.extend_from_slice(&self.new_epoch.to_le_bytes());
        out.extend_from_slice(&self.kem_ct.to_bytes());
        out.extend_from_slice(&self.next_kem_pk.to_bytes());
        out.extend_from_slice(&self.mac_tag);
        out
    }

    /// Parses a canonical `WPRK` v1 post-quantum rekey packet.
    pub fn from_bytes(data: &[u8]) -> Result<Self> {
        if data.len() != PQ_REKEY_BYTES
            || data[0..4] != PQ_REKEY_MAGIC
            || data[4] != PQ_REKEY_VERSION
        {
            return Err(WilisError::InvalidFormat(format!(
                "invalid PqRekeyPacket (expected WPRK v1, {PQ_REKEY_BYTES} bytes)"
            )));
        }
        let new_epoch = u64::from_le_bytes(data[5..13].try_into().expect("8 bytes"));
        let mut pos = 13;
        let kem_ct = KemCiphertext::from_bytes(&data[pos..pos + KEM_CT_BYTES])?;
        pos += KEM_CT_BYTES;
        let next_kem_pk = KemPublicKey::from_bytes(&data[pos..pos + KEM_PK_BYTES])?;
        pos += KEM_PK_BYTES;
        let mac_tag: [u8; TAG_BYTES] = data[pos..pos + TAG_BYTES]
            .try_into()
            .expect("32-byte MAC tag");
        Ok(Self {
            new_epoch,
            kem_ct,
            next_kem_pk,
            mac_tag,
        })
    }
}

fn handshake_transcript_hash(
    context: &[u8],
    responder_pk: &KemPublicKey,
    kem_ct: &KemCiphertext,
    initiator_next_pk: &KemPublicKey,
) -> [u8; HASH_BYTES] {
    let mut h = WilisHash::new();
    h.update(b"WHSH_V1");
    h.update(&(context.len() as u64).to_le_bytes());
    h.update(context);
    h.update(&responder_pk.to_bytes());
    h.update(&kem_ct.to_bytes());
    h.update(&initiator_next_pk.to_bytes());
    h.finalize()
}

fn derive_initial_root_and_session(
    pq_ss: &[u8; KEY_BYTES],
    transcript_hash: &[u8; HASH_BYTES],
) -> ([u8; KEY_BYTES], [u8; KEY_BYTES]) {
    let mut xof = WilisXof::new(b"WHSH_ROOT_V1");
    xof.absorb(&DOMAIN_RATCHET.to_le_bytes());
    xof.absorb(pq_ss);
    xof.absorb(transcript_hash);
    let mut out = [0u8; KEY_BYTES * 2];
    xof.squeeze(&mut out);
    let root: [u8; KEY_BYTES] = out[0..KEY_BYTES].try_into().expect("32 bytes");
    let sess: [u8; KEY_BYTES] = out[KEY_BYTES..KEY_BYTES * 2].try_into().expect("32 bytes");
    zeroize_bytes(&mut out);
    (root, sess)
}

fn derive_rekey_material(
    old_root: &[u8; KEY_BYTES],
    pq_ss: &[u8; KEY_BYTES],
    new_epoch: u64,
    kem_ct_bytes: &[u8],
    next_pk_bytes: &[u8],
) -> ([u8; KEY_BYTES], [u8; KEY_BYTES], [u8; KEY_BYTES]) {
    let mut xof = WilisXof::new(b"WRAT_PQ_PCS_V1");
    xof.absorb(&DOMAIN_RATCHET.to_le_bytes());
    xof.absorb(old_root);
    xof.absorb(pq_ss);
    xof.absorb(&new_epoch.to_le_bytes());
    xof.absorb(kem_ct_bytes);
    xof.absorb(next_pk_bytes);
    let mut out = [0u8; KEY_BYTES * 3];
    xof.squeeze(&mut out);
    let mac_key: [u8; KEY_BYTES] = out[0..KEY_BYTES].try_into().expect("32 bytes");
    let new_root: [u8; KEY_BYTES] = out[KEY_BYTES..KEY_BYTES * 2].try_into().expect("32 bytes");
    let new_sess: [u8; KEY_BYTES] = out[KEY_BYTES * 2..KEY_BYTES * 3]
        .try_into()
        .expect("32 bytes");
    zeroize_bytes(&mut out);
    (mac_key, new_root, new_sess)
}

fn build_rekey_mac_input(new_epoch: u64, kem_ct_bytes: &[u8], next_pk_bytes: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(11 + 8 + kem_ct_bytes.len() + next_pk_bytes.len());
    buf.extend_from_slice(b"WPRK_TAG_V1");
    buf.extend_from_slice(&new_epoch.to_le_bytes());
    buf.extend_from_slice(kem_ct_bytes);
    buf.extend_from_slice(next_pk_bytes);
    buf
}

fn build_epoch_aad(epoch: u64, user_aad: &[u8]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(15usize.saturating_add(user_aad.len()));
    aad.extend_from_slice(b"WRP2_E:");
    aad.extend_from_slice(&epoch.to_le_bytes());
    aad.extend_from_slice(user_aad);
    aad
}

fn derive_glare_material(
    pre_root: &[u8; KEY_BYTES],
    epoch: u64,
    ss_init: &[u8; KEY_BYTES],
    pk_init_bytes: &[u8],
    ss_resp: &[u8; KEY_BYTES],
    pk_resp_bytes: &[u8],
) -> ([u8; KEY_BYTES], [u8; KEY_BYTES]) {
    let mut xof = WilisXof::new(b"WRAT_PQ_GLARE_V1");
    xof.absorb(&DOMAIN_RATCHET.to_le_bytes());
    xof.absorb(pre_root);
    xof.absorb(&epoch.to_le_bytes());
    xof.absorb(ss_init);
    xof.absorb(pk_init_bytes);
    xof.absorb(ss_resp);
    xof.absorb(pk_resp_bytes);
    let mut out = [0u8; KEY_BYTES * 2];
    xof.squeeze(&mut out);
    let new_root: [u8; KEY_BYTES] = out[0..KEY_BYTES].try_into().expect("32 bytes");
    let new_sess: [u8; KEY_BYTES] = out[KEY_BYTES..KEY_BYTES * 2]
        .try_into()
        .expect("32 bytes");
    zeroize_bytes(&mut out);
    (new_root, new_sess)
}

struct PendingGlare {
    pre_root_key: [u8; KEY_BYTES],
    pre_local_kem_sk: KemSecretKey,
    our_pq_ss: [u8; KEY_BYTES],
    our_next_pk: KemPublicKey,
}

impl Drop for PendingGlare {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.pre_root_key);
        zeroize_bytes(&mut self.our_pq_ss);
    }
}

/// Post-Quantum Hybrid Ratchet Session providing BOTH per-message Forward Secrecy
/// and Post-Compromise Security (break-in recovery) via ephemeral `WilisKEM` ratcheting,
/// bounded previous-epoch in-flight message decryption, and deterministic simultaneous-rekey
/// glare resolution.
pub struct PqRatchetSession {
    root_key: [u8; KEY_BYTES],
    epoch: u64,
    is_initiator: bool,
    local_kem_sk: KemSecretKey,
    peer_kem_pk: KemPublicKey,
    inner: RatchetSession,
    prev_inner: Option<(u64, RatchetSession)>,
    pending_glare: Option<PendingGlare>,
}

impl PqRatchetSession {
    /// Initiates a mutually authenticated post-quantum handshake with `responder_kem_pk`,
    /// signing the transcript with `initiator_sign_sk` and returning `(session, HandshakeInit)`.
    pub fn initiate_handshake(
        initiator_sign_sk: &mut SigningKey,
        responder_kem_pk: &KemPublicKey,
        context: &[u8],
    ) -> Result<(Self, HandshakeInit)> {
        let (kem_ct, pq_ss) = encapsulate(responder_kem_pk)?;
        let (local_kem_sk, initiator_next_pk) = keygen()?;

        let transcript =
            handshake_transcript_hash(context, responder_kem_pk, &kem_ct, &initiator_next_pk);
        let signature = initiator_sign_sk.sign(&transcript)?;

        let (root_key, mut sess_secret) =
            derive_initial_root_and_session(pq_ss.as_bytes(), &transcript);
        let inner = RatchetSession::from_shared_secret(&sess_secret, true);
        zeroize_bytes(&mut sess_secret);

        let init = HandshakeInit {
            kem_ct,
            initiator_next_pk,
            signature,
        };
        let session = Self {
            root_key,
            epoch: 0,
            is_initiator: true,
            local_kem_sk,
            peer_kem_pk: responder_kem_pk.clone(),
            inner,
            prev_inner: None,
            pending_glare: None,
        };
        Ok((session, init))
    }

    /// Verifies an incoming [`HandshakeInit`] against `initiator_vk`, decapsulates the
    /// post-quantum shared secret with `responder_kem_sk`, and establishes the responder session.
    ///
    /// Note: Epoch 0 reuses `responder_kem_sk` as the initial local KEM key until the responder
    /// executes its first [`Self::initiate_rekey`] (`WPRK` v1) to rotate into a fresh ephemeral
    /// KEM keypair for full Post-Compromise Security.
    pub fn accept_handshake(
        responder_kem_sk: &KemSecretKey,
        initiator_vk: &VerifyingKey,
        init: &HandshakeInit,
        context: &[u8],
    ) -> Result<Self> {
        let transcript = handshake_transcript_hash(
            context,
            responder_kem_sk.public_key(),
            &init.kem_ct,
            &init.initiator_next_pk,
        );
        if !initiator_vk.verify(&transcript, &init.signature) {
            return Err(WilisError::AuthenticationFailed);
        }

        let pq_ss = decapsulate(responder_kem_sk, &init.kem_ct);
        let (root_key, mut sess_secret) =
            derive_initial_root_and_session(pq_ss.as_bytes(), &transcript);
        let inner = RatchetSession::from_shared_secret(&sess_secret, false);
        zeroize_bytes(&mut sess_secret);

        Ok(Self {
            root_key,
            epoch: 0,
            is_initiator: false,
            local_kem_sk: responder_kem_sk.clone(),
            peer_kem_pk: init.initiator_next_pk.clone(),
            inner,
            prev_inner: None,
            pending_glare: None,
        })
    }

    /// Returns the current Post-Compromise Security (PCS) ratchet epoch.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Returns `true` if this side initiated the session.
    pub fn is_initiator(&self) -> bool {
        self.is_initiator
    }

    /// Returns the number of outgoing messages sent in the current epoch.
    pub fn send_count(&self) -> u64 {
        self.inner.send_count()
    }

    /// Returns the expected next incoming message counter in the current epoch.
    pub fn recv_count(&self) -> u64 {
        self.inner.recv_count()
    }

    /// Bootstraps a [`PqRatchetSession`] from an already-authenticated 256-bit shared secret
    /// (such as `WilisPAKE`) plus exchanged ephemeral `WilisKEM` keys for full PCS rekeying.
    pub fn from_bootstrap(
        shared_secret: &[u8; KEY_BYTES],
        context: &[u8],
        is_initiator: bool,
        local_kem_sk: KemSecretKey,
        peer_kem_pk: KemPublicKey,
    ) -> Self {
        let mut h = WilisHash::new();
        h.update(b"WPQS_BOOT_V1");
        h.update(&(context.len() as u64).to_le_bytes());
        h.update(context);
        let ctx_hash = h.finalize();
        let (root_key, mut sess_secret) = derive_initial_root_and_session(shared_secret, &ctx_hash);
        let inner = RatchetSession::from_shared_secret(&sess_secret, is_initiator);
        zeroize_bytes(&mut sess_secret);
        Self {
            root_key,
            epoch: 0,
            is_initiator,
            local_kem_sk,
            peer_kem_pk,
            inner,
            prev_inner: None,
            pending_glare: None,
        }
    }

    /// Serializes the sensitive `PqRatchetSession` state (`WPQS` v1 when no previous-epoch
    /// receive window is active; `WPQS` v2 when retaining an in-flight previous-epoch window).
    /// Callers MUST encrypt at rest (e.g., via [`crate::ratchet::persist::seal_pq_session`])
    /// and zeroize the returned buffer immediately after use.
    pub fn to_state_bytes(&self) -> Vec<u8> {
        let mut sk_bytes = self.local_kem_sk.to_bytes();
        let pk_bytes = self.peer_kem_pk.to_bytes();
        let mut inner_bytes = self.inner.to_state_bytes();

        let (version, mut prev_data) = match &self.prev_inner {
            None => (1u8, None),
            Some((prev_ep, prev_sess)) => (2u8, Some((*prev_ep, prev_sess.to_state_bytes()))),
        };
        let extra = match &prev_data {
            None => 0,
            Some((_, pb)) => 8 + 4 + pb.len(),
        };

        let cap = 4 + 1 + 1 + 8 + KEY_BYTES + sk_bytes.len() + pk_bytes.len() + 4 + inner_bytes.len() + extra;
        let mut out = Vec::with_capacity(cap);
        out.extend_from_slice(b"WPQS");
        out.push(version);
        out.push(if self.is_initiator { 1 } else { 0 });
        out.extend_from_slice(&self.epoch.to_le_bytes());
        out.extend_from_slice(&self.root_key);
        out.extend_from_slice(&sk_bytes);
        out.extend_from_slice(&pk_bytes);
        out.extend_from_slice(&(inner_bytes.len() as u32).to_le_bytes());
        out.extend_from_slice(&inner_bytes);
        if let Some((prev_ep, ref mut pb)) = prev_data {
            out.extend_from_slice(&prev_ep.to_le_bytes());
            out.extend_from_slice(&(pb.len() as u32).to_le_bytes());
            out.extend_from_slice(pb);
            zeroize_bytes(pb);
        }

        zeroize_bytes(&mut sk_bytes);
        zeroize_bytes(&mut inner_bytes);
        out
    }

    /// Deserializes a `WPQS` v1 or v2 state buffer produced by [`Self::to_state_bytes`].
    pub fn from_state_bytes(data: &[u8]) -> Result<Self> {
        let fixed = 4 + 1 + 1 + 8 + KEY_BYTES + KEM_SK_BYTES + KEM_PK_BYTES + 4;
        if data.len() < fixed || &data[0..4] != b"WPQS" || (data[4] != 1 && data[4] != 2) {
            return Err(WilisError::InvalidFormat(
                "invalid or truncated WPQS ratchet session state".into(),
            ));
        }
        let version = data[4];
        let is_initiator = match data[5] {
            0 => false,
            1 => true,
            _ => {
                return Err(WilisError::InvalidFormat(
                    "invalid role flag in WPQS ratchet state".into(),
                ));
            }
        };
        let epoch = u64::from_le_bytes(data[6..14].try_into().expect("8 bytes"));
        let mut root_key = [0u8; KEY_BYTES];
        root_key.copy_from_slice(&data[14..46]);
        let mut pos = 46;
        let local_kem_sk = match KemSecretKey::from_bytes(&data[pos..pos + KEM_SK_BYTES]) {
            Ok(sk) => sk,
            Err(e) => {
                zeroize_bytes(&mut root_key);
                return Err(e);
            }
        };
        pos += KEM_SK_BYTES;
        let peer_kem_pk = match KemPublicKey::from_bytes(&data[pos..pos + KEM_PK_BYTES]) {
            Ok(pk) => pk,
            Err(e) => {
                zeroize_bytes(&mut root_key);
                return Err(e);
            }
        };
        pos += KEM_PK_BYTES;
        let inner_len = u32::from_le_bytes(data[pos..pos + 4].try_into().expect("4 bytes")) as usize;
        pos += 4;
        if data.len().saturating_sub(pos) < inner_len {
            zeroize_bytes(&mut root_key);
            return Err(WilisError::InvalidFormat(
                "non-canonical inner state length in WPQS".into(),
            ));
        }
        let inner = match RatchetSession::from_state_bytes(&data[pos..pos + inner_len]) {
            Ok(s) => s,
            Err(e) => {
                zeroize_bytes(&mut root_key);
                return Err(e);
            }
        };
        pos += inner_len;

        let prev_inner = if version == 1 {
            if pos != data.len() {
                zeroize_bytes(&mut root_key);
                return Err(WilisError::InvalidFormat(
                    "non-canonical trailing bytes in WPQS v1".into(),
                ));
            }
            None
        } else {
            if data.len().saturating_sub(pos) < 12 {
                zeroize_bytes(&mut root_key);
                return Err(WilisError::InvalidFormat(
                    "truncated previous-epoch window in WPQS v2".into(),
                ));
            }
            let prev_ep = u64::from_le_bytes(data[pos..pos + 8].try_into().expect("8 bytes"));
            pos += 8;
            let prev_len =
                u32::from_le_bytes(data[pos..pos + 4].try_into().expect("4 bytes")) as usize;
            pos += 4;
            if data.len() - pos != prev_len {
                zeroize_bytes(&mut root_key);
                return Err(WilisError::InvalidFormat(
                    "non-canonical previous-epoch state length in WPQS v2".into(),
                ));
            }
            let prev_sess = match RatchetSession::from_state_bytes(&data[pos..pos + prev_len]) {
                Ok(s) => s,
                Err(e) => {
                    zeroize_bytes(&mut root_key);
                    return Err(e);
                }
            };
            Some((prev_ep, prev_sess))
        };

        Ok(Self {
            root_key,
            epoch,
            is_initiator,
            local_kem_sk,
            peer_kem_pk,
            inner,
            prev_inner,
            pending_glare: None,
        })
    }

    /// Encrypts the next outgoing message within the current PCS epoch.
    pub fn encrypt_next(&mut self, plaintext: &[u8], user_aad: &[u8]) -> PqMessagePacket {
        let bound_aad = build_epoch_aad(self.epoch, user_aad);
        let inner = self.inner.encrypt_next(plaintext, &bound_aad);
        PqMessagePacket {
            epoch: self.epoch,
            inner,
        }
    }

    /// Authenticates and decrypts an incoming [`PqMessagePacket`], supporting in-flight
    /// messages from the immediately preceding epoch while rejecting stale, replayed, or
    /// tampered packets.
    pub fn decrypt_packet(&mut self, packet: &PqMessagePacket, user_aad: &[u8]) -> Result<Vec<u8>> {
        if packet.epoch == self.epoch {
            let bound_aad = build_epoch_aad(self.epoch, user_aad);
            let pt = self.inner.decrypt_packet(&packet.inner, &bound_aad)?;
            // Peer confirmed receipt of our rekey epoch -> immediately drop glare recovery keys
            self.pending_glare = None;
            return Ok(pt);
        }
        if let Some((prev_ep, ref mut prev_sess)) = self.prev_inner {
            if packet.epoch == prev_ep {
                let bound_aad = build_epoch_aad(prev_ep, user_aad);
                return prev_sess.decrypt_packet(&packet.inner, &bound_aad);
            }
        }
        Err(WilisError::AuthenticationFailed)
    }

    /// Performs a post-quantum `WilisKEM` ratchet step: mixes fresh Module-LWE entropy into
    /// `root_key`, rotates the local ephemeral KEM keypair, retains the previous epoch's
    /// receive window for in-flight messages, and returns an authenticated [`PqRekeyPacket`].
    pub fn initiate_rekey(&mut self) -> Result<PqRekeyPacket> {
        let old_epoch = self.epoch;
        let new_epoch = self
            .epoch
            .checked_add(1)
            .ok_or_else(|| WilisError::InvalidParameters("PQ ratchet epoch exhausted".into()))?;

        let (kem_ct, pq_ss) = encapsulate(&self.peer_kem_pk)?;
        let (new_local_sk, next_kem_pk) = keygen()?;

        let kem_ct_bytes = kem_ct.to_bytes();
        let next_pk_bytes = next_kem_pk.to_bytes();

        let (mut mac_key, mut new_root, mut new_sess) = derive_rekey_material(
            &self.root_key,
            pq_ss.as_bytes(),
            new_epoch,
            &kem_ct_bytes,
            &next_pk_bytes,
        );
        let mac_input = build_rekey_mac_input(new_epoch, &kem_ct_bytes, &next_pk_bytes);
        let mac_tag = mac(&mac_key, &mac_input);
        zeroize_bytes(&mut mac_key);

        let mut our_pq_ss = [0u8; KEY_BYTES];
        our_pq_ss.copy_from_slice(pq_ss.as_bytes());

        // Commit state advancement, retain bounded prev_inner receive window & glare recovery state
        let pre_root_key = self.root_key;
        self.root_key = new_root;
        zeroize_bytes(&mut new_root);
        self.epoch = new_epoch;
        let pre_local_kem_sk = core::mem::replace(&mut self.local_kem_sk, new_local_sk);
        let new_inner = RatchetSession::from_shared_secret(&new_sess, self.is_initiator);
        zeroize_bytes(&mut new_sess);
        let old_inner = core::mem::replace(&mut self.inner, new_inner);
        self.prev_inner = Some((old_epoch, old_inner));
        self.pending_glare = Some(PendingGlare {
            pre_root_key,
            pre_local_kem_sk,
            our_pq_ss,
            our_next_pk: next_kem_pk.clone(),
        });

        Ok(PqRekeyPacket {
            new_epoch,
            kem_ct,
            next_kem_pk,
            mac_tag,
        })
    }

    /// Authenticates and applies an incoming [`PqRekeyPacket`] transactionally:
    /// forged or out-of-order rekey packets are rejected without mutating session state.
    ///
    /// If both peers concurrently initiated a rekey at the same epoch ("glare"), deterministically
    /// merges BOTH fresh post-quantum KEM shared secrets and ephemeral public keys so both sides
    /// converge to the exact same session state without losing sync.
    pub fn accept_rekey(&mut self, rekey: &PqRekeyPacket) -> Result<()> {
        // Case 1: Simultaneous bidirectional rekey glare at the same target epoch
        if rekey.new_epoch == self.epoch {
            let Some(ref glare) = self.pending_glare else {
                return Err(WilisError::AuthenticationFailed);
            };
            let peer_ss = decapsulate(&glare.pre_local_kem_sk, &rekey.kem_ct);
            let kem_ct_bytes = rekey.kem_ct.to_bytes();
            let next_pk_bytes = rekey.next_kem_pk.to_bytes();

            let (mut mac_key, mut discard_root, mut discard_sess) = derive_rekey_material(
                &glare.pre_root_key,
                peer_ss.as_bytes(),
                rekey.new_epoch,
                &kem_ct_bytes,
                &next_pk_bytes,
            );
            let mac_input = build_rekey_mac_input(rekey.new_epoch, &kem_ct_bytes, &next_pk_bytes);
            let ok = verify_mac(&mac_key, &mac_input, &rekey.mac_tag);
            zeroize_bytes(&mut mac_key);
            zeroize_bytes(&mut discard_root);
            zeroize_bytes(&mut discard_sess);
            if !ok {
                return Err(WilisError::AuthenticationFailed);
            }

            let our_pk_bytes = glare.our_next_pk.to_bytes();
            let (mut merged_root, mut merged_sess) = if self.is_initiator {
                derive_glare_material(
                    &glare.pre_root_key,
                    self.epoch,
                    &glare.our_pq_ss,
                    &our_pk_bytes,
                    peer_ss.as_bytes(),
                    &next_pk_bytes,
                )
            } else {
                derive_glare_material(
                    &glare.pre_root_key,
                    self.epoch,
                    peer_ss.as_bytes(),
                    &next_pk_bytes,
                    &glare.our_pq_ss,
                    &our_pk_bytes,
                )
            };

            zeroize_bytes(&mut self.root_key);
            self.root_key = merged_root;
            zeroize_bytes(&mut merged_root);
            self.peer_kem_pk = rekey.next_kem_pk.clone();
            self.inner = RatchetSession::from_shared_secret(&merged_sess, self.is_initiator);
            zeroize_bytes(&mut merged_sess);
            self.pending_glare = None;
            return Ok(());
        }

        // Case 2: Standard sequential epoch advancement
        let expected_epoch = self
            .epoch
            .checked_add(1)
            .ok_or(WilisError::AuthenticationFailed)?;
        if rekey.new_epoch != expected_epoch {
            return Err(WilisError::AuthenticationFailed);
        }

        let pq_ss = decapsulate(&self.local_kem_sk, &rekey.kem_ct);
        let kem_ct_bytes = rekey.kem_ct.to_bytes();
        let next_pk_bytes = rekey.next_kem_pk.to_bytes();

        let (mut mac_key, mut new_root, mut new_sess) = derive_rekey_material(
            &self.root_key,
            pq_ss.as_bytes(),
            rekey.new_epoch,
            &kem_ct_bytes,
            &next_pk_bytes,
        );
        let mac_input = build_rekey_mac_input(rekey.new_epoch, &kem_ct_bytes, &next_pk_bytes);
        let ok = verify_mac(&mac_key, &mac_input, &rekey.mac_tag);
        zeroize_bytes(&mut mac_key);

        if !ok {
            zeroize_bytes(&mut new_root);
            zeroize_bytes(&mut new_sess);
            return Err(WilisError::AuthenticationFailed);
        }

        // Commit ONLY after MAC verification passes
        let old_epoch = self.epoch;
        zeroize_bytes(&mut self.root_key);
        self.root_key = new_root;
        zeroize_bytes(&mut new_root);
        self.epoch = rekey.new_epoch;
        self.peer_kem_pk = rekey.next_kem_pk.clone();
        let new_inner = RatchetSession::from_shared_secret(&new_sess, self.is_initiator);
        zeroize_bytes(&mut new_sess);
        let old_inner = core::mem::replace(&mut self.inner, new_inner);
        self.prev_inner = Some((old_epoch, old_inner));
        self.pending_glare = None;
        Ok(())
    }
}

impl Drop for PqRatchetSession {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.root_key);
    }
}

//! Parallel Multi-Core Merkle Tree Hash (`WilisTreeHash`) & Verified Range Streaming
//! Inclusion Proofs (`TreeProof`) built strictly on `WilisHash-256` + `std::thread::scope`.
//!
//! Splits input into 4 KiB leaves hashed in parallel across CPU cores, combines nodes into a
//! domain-separated binary Merkle tree, and supports `O(log N)` chunk verification without
//! reading the rest of a multi-GB file.

use crate::core::constants::{DOMAIN_HASH, HASH_BYTES, RATE_BYTES, ROUNDS_DATA, ROUNDS_FULL};
use crate::core::simd::permute_4x;
use crate::core::state::State;
use crate::error::{Result, WilisError};
use crate::hash::WilisHash;
use crate::utils::constant_time::ct_eq;

/// Leaf chunk size for `WilisTreeHash` (4 KiB).
pub const TREE_CHUNK_BYTES: usize = 4096;

/// Merkle inclusion proof authenticating one 4 KiB chunk against a 256-bit `WilisTreeHash` root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeProof {
    pub total_len: u64,
    pub chunk_index: u64,
    /// Sibling hashes from bottom to top, paired with `is_right_sibling` flag.
    pub siblings: Vec<([u8; HASH_BYTES], bool)>,
}

fn hash_leaf(chunk_index: u64, chunk: &[u8]) -> [u8; HASH_BYTES] {
    let mut h = WilisHash::new();
    h.update(b"WTRE_LF1");
    h.update(&chunk_index.to_le_bytes());
    h.update(&(chunk.len() as u64).to_le_bytes());
    h.update(chunk);
    h.finalize()
}

fn hash_parent(level: u32, left: &[u8; HASH_BYTES], right: &[u8; HASH_BYTES]) -> [u8; HASH_BYTES] {
    let mut h = WilisHash::new();
    h.update(b"WTRE_ND1");
    h.update(&level.to_le_bytes());
    h.update(left);
    h.update(right);
    h.finalize()
}

fn finalize_root(root_node: &[u8; HASH_BYTES], total_len: u64) -> [u8; HASH_BYTES] {
    let mut h = WilisHash::new();
    h.update(b"WTRE_RT1");
    h.update(&total_len.to_le_bytes());
    h.update(root_node);
    h.finalize()
}

/// SIMD 4-way parallel leaf hasher for four full `TREE_CHUNK_BYTES` (4 KiB) chunks.
/// Bit-for-bit identical to four independent `hash_leaf` calls using `WilisHash`.
fn hash_leaves_4x(indices: [u64; 4], chunks: [&[u8]; 4]) -> [[u8; HASH_BYTES]; 4] {
    let mut states = [State::zero(), State::zero(), State::zero(), State::zero()];
    for s in &mut states {
        s.words[5] = DOMAIN_HASH;
    }
    permute_4x(&mut states, ROUNDS_FULL);

    // Block 0: b"WTRE_LF1" (8B) || chunk_index (8B)
    for lane in 0..4 {
        let mut blk = [0u8; RATE_BYTES];
        blk[0..8].copy_from_slice(b"WTRE_LF1");
        blk[8..16].copy_from_slice(&indices[lane].to_le_bytes());
        states[lane].xor_rate_block(&blk);
    }
    permute_4x(&mut states, ROUNDS_DATA);

    // Block 1: chunk_len (8B) || chunk[0..8]
    let len_le = (TREE_CHUNK_BYTES as u64).to_le_bytes();
    for lane in 0..4 {
        let mut blk = [0u8; RATE_BYTES];
        blk[0..8].copy_from_slice(&len_le);
        blk[8..16].copy_from_slice(&chunks[lane][0..8]);
        states[lane].xor_rate_block(&blk);
    }
    permute_4x(&mut states, ROUNDS_DATA);

    // Blocks 2..257: 255 full 16-byte blocks covering chunk[8..4088]
    let mut off = 8usize;
    while off + RATE_BYTES <= TREE_CHUNK_BYTES {
        for lane in 0..4 {
            let blk: &[u8; RATE_BYTES] = chunks[lane][off..off + RATE_BYTES]
                .try_into()
                .expect("16-byte chunk block");
            states[lane].xor_rate_block(blk);
        }
        permute_4x(&mut states, ROUNDS_DATA);
        off += RATE_BYTES;
    }

    // Final padded block: chunk[4088..4096] (8B) || 0x80 || 0x00*7
    let rem = TREE_CHUNK_BYTES - off;
    for lane in 0..4 {
        let mut padded = [0u8; RATE_BYTES];
        padded[..rem].copy_from_slice(&chunks[lane][off..]);
        padded[rem] = 0x80;
        states[lane].xor_rate_block(&padded);
    }
    permute_4x(&mut states, ROUNDS_FULL);

    let mut digests = [[0u8; HASH_BYTES]; 4];
    for lane in 0..4 {
        digests[lane][0..RATE_BYTES].copy_from_slice(&states[lane].rate_bytes());
    }
    permute_4x(&mut states, ROUNDS_FULL);
    for lane in 0..4 {
        digests[lane][RATE_BYTES..HASH_BYTES].copy_from_slice(&states[lane].rate_bytes());
    }
    digests
}

/// SIMD 4-way parallel internal node hasher for four `(left, right)` Merkle parent pairs.
/// Bit-for-bit identical to four independent `hash_parent` calls.
fn hash_parents_4x(
    level: u32,
    pairs: [(&[u8; HASH_BYTES], &[u8; HASH_BYTES]); 4],
) -> [[u8; HASH_BYTES]; 4] {
    let mut states = [State::zero(), State::zero(), State::zero(), State::zero()];
    for s in &mut states {
        s.words[5] = DOMAIN_HASH;
    }
    permute_4x(&mut states, ROUNDS_FULL);

    let level_le = level.to_le_bytes();
    let mut bufs = [[0u8; 76]; 4];
    for lane in 0..4 {
        bufs[lane][0..8].copy_from_slice(b"WTRE_ND1");
        bufs[lane][8..12].copy_from_slice(&level_le);
        bufs[lane][12..44].copy_from_slice(pairs[lane].0);
        bufs[lane][44..76].copy_from_slice(pairs[lane].1);
    }

    for blk_idx in 0..4 {
        let start = blk_idx * RATE_BYTES;
        for lane in 0..4 {
            let blk: &[u8; RATE_BYTES] = bufs[lane][start..start + RATE_BYTES]
                .try_into()
                .expect("16-byte parent block");
            states[lane].xor_rate_block(blk);
        }
        permute_4x(&mut states, ROUNDS_DATA);
    }

    // Final 12 bytes (64..76) + 0x80 padding
    for lane in 0..4 {
        let mut padded = [0u8; RATE_BYTES];
        padded[0..12].copy_from_slice(&bufs[lane][64..76]);
        padded[12] = 0x80;
        states[lane].xor_rate_block(&padded);
    }
    permute_4x(&mut states, ROUNDS_FULL);

    let mut digests = [[0u8; HASH_BYTES]; 4];
    for lane in 0..4 {
        digests[lane][0..RATE_BYTES].copy_from_slice(&states[lane].rate_bytes());
    }
    permute_4x(&mut states, ROUNDS_FULL);
    for lane in 0..4 {
        digests[lane][RATE_BYTES..HASH_BYTES].copy_from_slice(&states[lane].rate_bytes());
    }
    digests
}

fn hash_leaf_slice(start_idx: u64, chunk_slice: &[&[u8]], out: &mut [[u8; HASH_BYTES]]) {
    let mut i = 0usize;
    while i + 4 <= chunk_slice.len()
        && chunk_slice[i].len() == TREE_CHUNK_BYTES
        && chunk_slice[i + 1].len() == TREE_CHUNK_BYTES
        && chunk_slice[i + 2].len() == TREE_CHUNK_BYTES
        && chunk_slice[i + 3].len() == TREE_CHUNK_BYTES
    {
        let base = start_idx + i as u64;
        let res = hash_leaves_4x(
            [base, base + 1, base + 2, base + 3],
            [
                chunk_slice[i],
                chunk_slice[i + 1],
                chunk_slice[i + 2],
                chunk_slice[i + 3],
            ],
        );
        out[i..i + 4].copy_from_slice(&res);
        i += 4;
    }
    while i < chunk_slice.len() {
        out[i] = hash_leaf(start_idx + i as u64, chunk_slice[i]);
        i += 1;
    }
}

fn reduce_merkle_level(level: u32, level_nodes: &[[u8; HASH_BYTES]]) -> Vec<[u8; HASH_BYTES]> {
    let mut next = Vec::with_capacity(level_nodes.len().div_ceil(2));
    let mut i = 0usize;
    while i + 8 <= level_nodes.len() {
        let batch = hash_parents_4x(
            level,
            [
                (&level_nodes[i], &level_nodes[i + 1]),
                (&level_nodes[i + 2], &level_nodes[i + 3]),
                (&level_nodes[i + 4], &level_nodes[i + 5]),
                (&level_nodes[i + 6], &level_nodes[i + 7]),
            ],
        );
        next.extend_from_slice(&batch);
        i += 8;
    }
    while i < level_nodes.len() {
        if i + 1 < level_nodes.len() {
            next.push(hash_parent(level, &level_nodes[i], &level_nodes[i + 1]));
        } else {
            // Odd trailing node promoted deterministically without duplicating leaf hashes
            next.push(level_nodes[i]);
        }
        i += 2;
    }
    next
}

fn compute_leaf_hashes(data: &[u8]) -> Vec<[u8; HASH_BYTES]> {
    if data.is_empty() {
        return vec![hash_leaf(0, &[])];
    }

    let chunks: Vec<&[u8]> = data.chunks(TREE_CHUNK_BYTES).collect();
    let num_chunks = chunks.len();
    let threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .min(8);

    let mut leaves = vec![[0u8; HASH_BYTES]; num_chunks];
    // Parallelize via pure-std scoped threads + 4-way SIMD when payload spans >= 8 chunks (32 KiB+)
    if threads > 1 && num_chunks >= 8 {
        let per_thread = num_chunks.div_ceil(threads);
        std::thread::scope(|scope| {
            let mut offset = 0usize;
            for slice in leaves.chunks_mut(per_thread) {
                let start = offset;
                let end = start + slice.len();
                let chunk_slice = &chunks[start..end];
                scope.spawn(move || {
                    hash_leaf_slice(start as u64, chunk_slice, slice);
                });
                offset = end;
            }
        });
    } else {
        hash_leaf_slice(0, &chunks, &mut leaves);
    }
    leaves
}

/// Computes the 256-bit parallel multi-core + 4-way SIMD `WilisTreeHash` root digest of `data`.
pub fn tree_hash(data: &[u8]) -> [u8; HASH_BYTES] {
    let mut level_nodes = compute_leaf_hashes(data);
    let mut level: u32 = 0;

    while level_nodes.len() > 1 {
        level_nodes = reduce_merkle_level(level, &level_nodes);
        level += 1;
    }

    finalize_root(&level_nodes[0], data.len() as u64)
}

/// Generates a compact `O(log N)` Merkle inclusion proof for chunk `chunk_index` of `data`,
/// returning `(root_hash, chunk_bytes, TreeProof)`.
pub fn build_chunk_proof(
    data: &[u8],
    chunk_index: u64,
) -> Result<([u8; HASH_BYTES], Vec<u8>, TreeProof)> {
    let mut level_nodes = compute_leaf_hashes(data);
    let total_chunks = level_nodes.len() as u64;
    if chunk_index >= total_chunks {
        return Err(WilisError::InvalidParameters(format!(
            "chunk_index {chunk_index} out of range (total chunks: {total_chunks})"
        )));
    }

    let chunk_bytes = if data.is_empty() {
        Vec::new()
    } else {
        let start = (chunk_index as usize) * TREE_CHUNK_BYTES;
        let end = (start + TREE_CHUNK_BYTES).min(data.len());
        data[start..end].to_vec()
    };

    let mut siblings = Vec::new();
    let mut idx = chunk_index as usize;
    let mut level: u32 = 0;

    while level_nodes.len() > 1 {
        let is_left = (idx & 1) == 0;
        if is_left {
            if idx + 1 < level_nodes.len() {
                siblings.push((level_nodes[idx + 1], true));
            }
        } else {
            siblings.push((level_nodes[idx - 1], false));
        }

        level_nodes = reduce_merkle_level(level, &level_nodes);
        idx >>= 1;
        level += 1;
    }

    let root = finalize_root(&level_nodes[0], data.len() as u64);
    Ok((
        root,
        chunk_bytes,
        TreeProof {
            total_len: data.len() as u64,
            chunk_index,
            siblings,
        },
    ))
}

/// Verifies a single 4 KiB chunk and its [`TreeProof`] against `expected_root` in constant time.
pub fn verify_chunk_proof(
    expected_root: &[u8; HASH_BYTES],
    chunk: &[u8],
    proof: &TreeProof,
) -> bool {
    if chunk.len() > TREE_CHUNK_BYTES {
        return false;
    }
    let total_chunks = if proof.total_len == 0 {
        1u64
    } else {
        proof.total_len.div_ceil(TREE_CHUNK_BYTES as u64)
    };
    if proof.chunk_index >= total_chunks {
        return false;
    }

    let mut cur = hash_leaf(proof.chunk_index, chunk);
    let mut idx = proof.chunk_index;
    let mut level_count = total_chunks;
    let mut level: u32 = 0;
    let mut sib_iter = proof.siblings.iter();

    while level_count > 1 {
        let is_left = (idx & 1) == 0;
        if is_left {
            if idx + 1 < level_count {
                let Some(&(sib, is_right_sib)) = sib_iter.next() else {
                    return false;
                };
                if !is_right_sib {
                    return false;
                }
                cur = hash_parent(level, &cur, &sib);
            }
        } else {
            let Some(&(sib, is_right_sib)) = sib_iter.next() else {
                return false;
            };
            if is_right_sib {
                return false;
            }
            cur = hash_parent(level, &sib, &cur);
        }
        idx >>= 1;
        level_count = level_count.div_ceil(2);
        level += 1;
    }

    if sib_iter.next().is_some() {
        return false;
    }

    let computed_root = finalize_root(&cur, proof.total_len);
    ct_eq(&computed_root, expected_root)
}

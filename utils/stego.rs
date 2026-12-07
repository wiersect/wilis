//! Pure-Rust Lossless BMP (24-bit RGB) & WAV (16-bit PCM) Keyed-Scatter LSB Steganography (`WilisStego`).
//!
//! Instead of sequential LSB embedding (trivially caught by chi-squared steganalysis),
//! `WilisStego` uses `WilisXOF` seeded by a 256-bit stego key to perform a Fisher-Yates
//! permutation of carrier byte positions before embedding length-prefixed, authenticated
//! payloads across scattered LSBs (1 bit per carrier channel/sample byte).

use std::collections::HashMap;

use crate::core::constants::KEY_BYTES;
use crate::error::{Result, WilisError};
use crate::hash::hash;
use crate::utils::constant_time::ct_eq;
use crate::utils::zeroize::zeroize_bytes;
use crate::xof::WilisXof;

const STEGO_MAGIC: [u8; 4] = *b"WSTG";

/// Supported lossless cover media formats detected automatically from magic headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CarrierFormat {
    /// Uncompressed 24-bit or 32-bit Windows BMP image (`"BM"`).
    Bmp,
    /// Uncompressed 16-bit PCM RIFF/WAVE audio (`"RIFF....WAVE"`).
    Wav,
}

#[derive(Debug, Clone, Copy)]
enum CarrierLayout {
    Bmp {
        pixel_off: usize,
        row_active_bytes: usize,
        row_stride: usize,
        total_slots: usize,
    },
    Wav {
        data_off: usize,
        total_slots: usize,
    },
}

impl CarrierLayout {
    fn format(self) -> CarrierFormat {
        match self {
            CarrierLayout::Bmp { .. } => CarrierFormat::Bmp,
            CarrierLayout::Wav { .. } => CarrierFormat::Wav,
        }
    }

    fn total_slots(self) -> usize {
        match self {
            CarrierLayout::Bmp { total_slots, .. } => total_slots,
            CarrierLayout::Wav { total_slots, .. } => total_slots,
        }
    }

    /// Maps logical carrier bit slot `slot` to its exact byte index in the cover buffer,
    /// strictly skipping BMP headers, 4-byte scanline row padding, and trailing metadata.
    #[inline]
    fn byte_offset(self, slot: usize) -> usize {
        match self {
            CarrierLayout::Bmp {
                pixel_off,
                row_active_bytes,
                row_stride,
                ..
            } => {
                let row = slot / row_active_bytes;
                let col = slot % row_active_bytes;
                pixel_off + row * row_stride + col
            }
            CarrierLayout::Wav { data_off, .. } => data_off + slot * 2,
        }
    }
}

/// Parses and strictly validates the mutable active sample/pixel layout of a BMP or WAV file.
fn parse_carrier_layout(cover: &[u8]) -> Result<CarrierLayout> {
    // BMP: "BM", pixel_off >= 14 + dib_size (dib_size >= 40), planes == 1, bpp in {24, 32},
    // compression == 0, positive width, non-zero height, and complete pixel array inside `cover`.
    if cover.len() >= 54 && &cover[0..2] == b"BM" {
        let pixel_off = u32::from_le_bytes(cover[10..14].try_into().expect("4 bytes")) as usize;
        let dib_size = u32::from_le_bytes(cover[14..18].try_into().expect("4 bytes")) as usize;
        let raw_w = i32::from_le_bytes(cover[18..22].try_into().expect("4 bytes"));
        let raw_h = i32::from_le_bytes(cover[22..26].try_into().expect("4 bytes"));
        let planes = u16::from_le_bytes(cover[26..28].try_into().expect("2 bytes"));
        let bpp = u16::from_le_bytes(cover[28..30].try_into().expect("2 bytes"));
        let comp = u32::from_le_bytes(cover[30..34].try_into().expect("4 bytes"));

        let min_pixel_off = 14usize.checked_add(dib_size).ok_or_else(|| {
            WilisError::InvalidFormat("BMP DIB header size overflow".into())
        })?;
        if dib_size < 40
            || pixel_off < min_pixel_off
            || pixel_off >= cover.len()
            || planes != 1
            || comp != 0
            || (bpp != 24 && bpp != 32)
            || raw_w <= 0
            || raw_h == 0
            || raw_h == i32::MIN
        {
            return Err(WilisError::InvalidFormat(
                "BMP carrier must be a valid uncompressed 24-bit or 32-bit RGB image".into(),
            ));
        }

        let width = raw_w as usize;
        let height = raw_h.unsigned_abs() as usize;
        let bpp_bytes = (bpp / 8) as usize;
        let row_active_bytes = width.checked_mul(bpp_bytes).ok_or_else(|| {
            WilisError::InvalidFormat("BMP width overflow".into())
        })?;
        let row_stride = row_active_bytes
            .checked_add(3)
            .map(|v| (v / 4) * 4)
            .ok_or_else(|| WilisError::InvalidFormat("BMP row stride overflow".into()))?;
        let img_bytes = row_stride.checked_mul(height).ok_or_else(|| {
            WilisError::InvalidFormat("BMP image byte length overflow".into())
        })?;
        let end_off = pixel_off.checked_add(img_bytes).ok_or_else(|| {
            WilisError::InvalidFormat("BMP pixel data range overflow".into())
        })?;
        if end_off > cover.len() {
            return Err(WilisError::InvalidFormat(
                "truncated BMP pixel array".into(),
            ));
        }
        let total_slots = row_active_bytes.checked_mul(height).ok_or_else(|| {
            WilisError::InvalidFormat("BMP slot count overflow".into())
        })?;
        return Ok(CarrierLayout::Bmp {
            pixel_off,
            row_active_bytes,
            row_stride,
            total_slots,
        });
    }

    // WAV: "RIFF" <size> "WAVE", locate "data" subchunk, verify PCM format == 1, bits_per_sample == 16
    if cover.len() >= 44 && &cover[0..4] == b"RIFF" && &cover[8..12] == b"WAVE" {
        let mut pos = 12usize;
        let mut is_pcm16 = false;
        while pos + 8 <= cover.len() {
            let chunk_id = &cover[pos..pos + 4];
            let chunk_len = u32::from_le_bytes(cover[pos + 4..pos + 8].try_into().expect("4 bytes")) as usize;
            pos += 8;
            if chunk_len > cover.len().saturating_sub(pos) {
                return Err(WilisError::InvalidFormat("truncated WAV subchunk".into()));
            }
            if chunk_id == b"fmt " && chunk_len >= 16 {
                let audio_fmt = u16::from_le_bytes(cover[pos..pos + 2].try_into().expect("2 bytes"));
                let bps = u16::from_le_bytes(cover[pos + 14..pos + 16].try_into().expect("2 bytes"));
                is_pcm16 = audio_fmt == 1 && bps == 16;
            } else if chunk_id == b"data" {
                if !is_pcm16 {
                    return Err(WilisError::InvalidFormat(
                        "WAV carrier must be uncompressed 16-bit PCM".into(),
                    ));
                }
                // Stride = 2 bytes per 16-bit sample (embed strictly in LSB of low byte -> imperceptible)
                return Ok(CarrierLayout::Wav {
                    data_off: pos,
                    total_slots: chunk_len / 2,
                });
            }
            pos = pos.saturating_add(chunk_len).saturating_add(chunk_len & 1);
        }
    }

    Err(WilisError::InvalidFormat(
        "unsupported steganography carrier (expected uncompressed 24/32-bit BMP or 16-bit PCM WAV)".into(),
    ))
}

/// Generates a deterministic sparse Fisher-Yates shuffled index list of the first `needed_bits`
/// carrier slots in `O(needed_bits)` RAM and time using `WilisXOF(stego_key)`.
///
/// Mathematically identical to materializing `(0..total_slots)` and swapping, without allocating
/// gigabytes of index memory for large cover files.
fn scattered_positions(stego_key: &[u8; KEY_BYTES], total_slots: usize, needed_bits: usize) -> Vec<usize> {
    let mut overrides: HashMap<usize, usize> = HashMap::with_capacity(needed_bits.saturating_mul(2));
    let mut out = Vec::with_capacity(needed_bits);
    let mut xof = WilisXof::new(b"WSTG_PERM_V1");
    xof.absorb(stego_key);
    xof.absorb(&(total_slots as u64).to_le_bytes());

    let mut rnd_buf = [0u8; 64];
    let mut rpos = 64;
    for i in 0..needed_bits {
        if rpos + 8 > rnd_buf.len() {
            xof.squeeze(&mut rnd_buf);
            rpos = 0;
        }
        let r = u64::from_le_bytes(rnd_buf[rpos..rpos + 8].try_into().expect("8 bytes"));
        rpos += 8;
        let rem = (total_slots - i) as u64;
        let j = i + (r % rem) as usize;
        let val_i = overrides.get(&i).copied().unwrap_or(i);
        let val_j = overrides.get(&j).copied().unwrap_or(j);
        overrides.insert(j, val_i);
        out.push(val_j);
    }
    zeroize_bytes(&mut rnd_buf);
    out
}

/// Returns maximum payload capacity in bytes for `cover` (excluding 16-byte internal framing).
pub fn stego_capacity_bytes(cover: &[u8]) -> Result<(CarrierFormat, usize)> {
    let layout = parse_carrier_layout(cover)?;
    let total_bytes = layout.total_slots() / 8;
    Ok((layout.format(), total_bytes.saturating_sub(16)))
}

/// Embeds `payload` (e.g., an encrypted `WILS`/`WPKE` container) into a BMP or WAV carrier
/// using `stego_key`-driven scattered LSB embedding.
pub fn stego_embed(cover: &[u8], stego_key: &[u8; KEY_BYTES], payload: &[u8]) -> Result<Vec<u8>> {
    let layout = parse_carrier_layout(cover)?;
    let total_slots = layout.total_slots();

    let payload_len_u32 = u32::try_from(payload.len())
        .map_err(|_| WilisError::InvalidParameters("stego payload exceeds u32 length".into()))?;

    // Framed payload: [ "WSTG": 4B ][ len: u32 LE ][ hash8: 8B ][ payload... ]
    let mut framed = Vec::with_capacity(16 + payload.len());
    framed.extend_from_slice(&STEGO_MAGIC);
    framed.extend_from_slice(&payload_len_u32.to_le_bytes());
    let chk = hash(payload);
    framed.extend_from_slice(&chk[0..8]);
    framed.extend_from_slice(payload);

    let needed_bits = framed.len().checked_mul(8).ok_or_else(|| {
        zeroize_bytes(&mut framed);
        WilisError::InvalidParameters("stego payload bit-length overflow".into())
    })?;
    if needed_bits > total_slots {
        zeroize_bytes(&mut framed);
        return Err(WilisError::InvalidParameters(format!(
            "payload ({} bytes) exceeds carrier capacity ({} bytes)",
            payload.len(),
            (total_slots / 8).saturating_sub(16)
        )));
    }

    let positions = scattered_positions(stego_key, total_slots, needed_bits);
    let mut out = cover.to_vec();
    for (bit_idx, &slot) in positions.iter().enumerate() {
        let byte_val = framed[bit_idx / 8];
        let bit = (byte_val >> (bit_idx % 8)) & 1;
        let target_idx = layout.byte_offset(slot);
        out[target_idx] = (out[target_idx] & 0xFE) | bit;
    }
    zeroize_bytes(&mut framed);
    Ok(out)
}

/// Extracts and verifies a scattered-LSB payload from a BMP or WAV stego file using `stego_key`.
pub fn stego_extract(stego: &[u8], stego_key: &[u8; KEY_BYTES]) -> Result<Vec<u8>> {
    let layout = parse_carrier_layout(stego)?;
    let total_slots = layout.total_slots();
    if total_slots < 16 * 8 {
        return Err(WilisError::InvalidFormat("carrier too small to hold stego header".into()));
    }

    // Extract 16-byte header first to recover payload length
    let hdr_pos = scattered_positions(stego_key, total_slots, 16 * 8);
    let mut hdr = [0u8; 16];
    for (bit_idx, &slot) in hdr_pos.iter().enumerate() {
        let bit = stego[layout.byte_offset(slot)] & 1;
        hdr[bit_idx / 8] |= bit << (bit_idx % 8);
    }

    if hdr[0..4] != STEGO_MAGIC {
        return Err(WilisError::AuthenticationFailed);
    }
    let payload_len = u32::from_le_bytes(hdr[4..8].try_into().expect("4 bytes")) as usize;
    let expected_chk: [u8; 8] = hdr[8..16].try_into().expect("8 bytes");
    let total_bits = (16usize.saturating_add(payload_len)).saturating_mul(8);
    if total_bits > total_slots {
        return Err(WilisError::AuthenticationFailed);
    }

    let all_pos = scattered_positions(stego_key, total_slots, total_bits);
    let mut payload = vec![0u8; payload_len];
    for (i, &slot) in all_pos[16 * 8..].iter().enumerate() {
        let bit = stego[layout.byte_offset(slot)] & 1;
        payload[i / 8] |= bit << (i % 8);
    }

    let actual_chk = hash(&payload);
    if !ct_eq(&actual_chk[0..8], &expected_chk) {
        zeroize_bytes(&mut payload);
        return Err(WilisError::AuthenticationFailed);
    }
    Ok(payload)
}

/// Generates a minimal valid uncompressed 24-bit RGB BMP cover image (`width x height`)
/// — useful for testing and generating clean cover carriers with zero external libraries.
///
/// # Panics
/// Panics if `width == 0`, `height == 0`, or the resulting BMP exceeds the 4 GiB `u32` BMP limit.
pub fn generate_blank_bmp(width: u32, height: u32) -> Vec<u8> {
    assert!(
        width > 0 && height > 0 && width <= (i32::MAX as u32) && height <= (i32::MAX as u32),
        "BMP width and height must be within 1..={}",
        i32::MAX
    );
    let row_bytes = (width as usize)
        .checked_mul(3)
        .expect("BMP row byte width overflow");
    let row_padded = row_bytes
        .checked_add(3)
        .map(|v| (v / 4) * 4)
        .expect("BMP row stride overflow");
    let img_size = row_padded
        .checked_mul(height as usize)
        .expect("BMP image byte size overflow");
    let file_size = 54usize
        .checked_add(img_size)
        .expect("BMP file size overflow");
    let file_size_u32 = u32::try_from(file_size).expect("BMP exceeds 4 GiB u32 format limit");
    let img_size_u32 = u32::try_from(img_size).expect("BMP image exceeds 4 GiB u32 format limit");

    let mut bmp = vec![0u8; file_size];
    bmp[0..2].copy_from_slice(b"BM");
    bmp[2..6].copy_from_slice(&file_size_u32.to_le_bytes());
    bmp[10..14].copy_from_slice(&54u32.to_le_bytes());
    bmp[14..18].copy_from_slice(&40u32.to_le_bytes());
    bmp[18..22].copy_from_slice(&width.to_le_bytes());
    bmp[22..26].copy_from_slice(&height.to_le_bytes());
    bmp[26..28].copy_from_slice(&1u16.to_le_bytes());
    bmp[28..30].copy_from_slice(&24u16.to_le_bytes());
    bmp[34..38].copy_from_slice(&img_size_u32.to_le_bytes());
    bmp
}

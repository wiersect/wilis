//! Round-by-round Strict Avalanche Criterion (SAC) and Bit Independence Criterion (BIC).

use crate::core::constants::{MAX_ROUNDS, STATE_WORDS};
use crate::core::permute::permute;
use crate::core::state::State;

/// Avalanche diffusion statistics for a given number of rounds.
#[derive(Debug, Clone)]
pub struct RoundAvalanche {
    pub rounds: usize,
    pub avg_bits_flipped: f64,
    pub avg_percent: f64,
    pub min_bits: u32,
    pub max_bits: u32,
    pub full_diffusion: bool,
}

/// Bit Independence Criterion (BIC) summary measuring pairwise output-bit correlation.
#[derive(Debug, Clone)]
pub struct BicResult {
    pub max_abs_correlation: f64,
    pub avg_abs_correlation: f64,
    pub passed: bool,
}

/// Evaluates Strict Avalanche Criterion across rounds `1..=16` by flipping every single
/// bit of a 384-bit state across 4 distinct starting states (`1,536` bit-flip trials/round).
pub fn analyze_avalanche_by_round() -> Vec<RoundAvalanche> {
    let base_states = [
        State::from_words([
            0x1928_3746_5564_7382,
            0x91A0_BFCF_DEDD_ECEB,
            0x0102_0304_0506_0708,
            0x8070_6050_4030_2010,
            0xFACE_B00C_1234_5678,
            0x9988_7766_5544_3322,
        ]),
        State::from_words([0, 0, 0, 0, 0, 0]),
        State::from_words([
            u64::MAX,
            0xAAAA_5555_AAAA_5555,
            0x5555_AAAA_5555_AAAA,
            0x0F0F_0F0F_0F0F_0F0F,
            0xF0F0_F0F0_F0F0_F0F0,
            0x0123_4567_89AB_CDEF,
        ]),
        State::from_words([
            0x5749_4C49_535F_5341,
            0x243F_6A88_85A3_08D3,
            0x1319_8A2E_0370_7344,
            0xA409_3822_299F_31D0,
            0x082E_FA98_EC4E_6C89,
            0x4528_21E6_38D0_1377,
        ]),
    ];

    let total_trials = (base_states.len() * 384) as f64;
    let mut results = Vec::with_capacity(MAX_ROUNDS);
    for rounds in 1..=MAX_ROUNDS {
        let mut total_flipped: u64 = 0;
        let mut min_bits: u32 = 384;
        let mut max_bits: u32 = 0;

        for base_state in &base_states {
            let mut base_out = base_state.clone();
            permute(&mut base_out, rounds);

            for bit in 0..384usize {
                let mut perturbed = base_state.clone();
                perturbed.words[bit / 64] ^= 1u64 << (bit % 64);
                permute(&mut perturbed, rounds);

                let mut dist = 0u32;
                for w in 0..STATE_WORDS {
                    dist += (base_out.words[w] ^ perturbed.words[w]).count_ones();
                }
                total_flipped += dist as u64;
                min_bits = min_bits.min(dist);
                max_bits = max_bits.max(dist);
            }
        }

        let avg_bits = total_flipped as f64 / total_trials;
        let avg_percent = (avg_bits / 384.0) * 100.0;
        let full_diffusion =
            (47.5..=52.5).contains(&avg_percent) && min_bits >= 132 && max_bits <= 252;

        results.push(RoundAvalanche {
            rounds,
            avg_bits_flipped: avg_bits,
            avg_percent,
            min_bits,
            max_bits,
            full_diffusion,
        });
    }
    results
}

/// Evaluates the Webster-Tavares Bit Independence Criterion (BIC) on full 16-round `WilisPerm-384`.
///
/// For 6 fixed input bit positions (one in each 64-bit state word), runs `samples` pseudo-random
/// input trials and measures pairwise output-bit flip correlation across ALL `C(384, 2) = 73,536`
/// output bit pairs spanning the entire 384-bit state (ideal correlation = 0.0).
pub fn analyze_bic(samples: usize) -> BicResult {
    if samples == 0 {
        return BicResult {
            max_abs_correlation: 1.0,
            avg_abs_correlation: 1.0,
            passed: false,
        };
    }

    const FIXED_INPUT_BITS: [usize; 6] = [0, 71, 142, 213, 284, 355];
    let blocks = samples.div_ceil(64);
    let n = samples as f64;
    let mut max_corr = 0.0f64;
    let mut sum_corr = 0.0f64;
    let mut pairs: u64 = 0;

    for (bit_idx, &fixed_bit) in FIXED_INPUT_BITS.iter().enumerate() {
        let mut hist = vec![vec![0u64; blocks]; 384];

        let mut seed = State::from_words([
            0x5749_4C49_5301_0203u64.wrapping_add((bit_idx as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)),
            0x1122_3344_5566_7788 ^ (fixed_bit as u64),
            0x99AA_BBCC_DDEE_FF00,
            0x0F1E_2D3C_4B5A_6978,
            0xA5A5_5A5A_C3C3_3C3C,
            0x1357_9BDF_2468_ACE0,
        ]);

        for t in 0..samples {
            seed.words[0] = seed.words[0].wrapping_add(0x9E37_79B9_7F4A_7C15);
            seed.words[2] ^= (t as u64).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            seed.words[4] = seed.words[4].rotate_left(13) ^ (t as u64);

            let mut out_a = seed.clone();
            let mut out_b = seed.clone();
            out_b.words[fixed_bit / 64] ^= 1u64 << (fixed_bit % 64);

            permute(&mut out_a, MAX_ROUNDS);
            permute(&mut out_b, MAX_ROUNDS);

            let blk = t / 64;
            let mask = 1u64 << (t % 64);
            for w in 0..STATE_WORDS {
                let mut diff = out_a.words[w] ^ out_b.words[w];
                let base_bit = w * 64;
                while diff != 0 {
                    let tz = diff.trailing_zeros() as usize;
                    hist[base_bit + tz][blk] |= mask;
                    diff &= diff - 1;
                }
            }
        }

        for i in 0..384 {
            for j in (i + 1)..384 {
                let mut disagree = 0usize;
                for b in 0..blocks {
                    disagree += (hist[i][b] ^ hist[j][b]).count_ones() as usize;
                }
                let same = samples - disagree;
                let p_same = same as f64 / n;
                let corr = (2.0 * p_same - 1.0).abs();
                max_corr = max_corr.max(corr);
                sum_corr += corr;
                pairs += 1;
            }
        }
    }

    let avg_corr = sum_corr / pairs as f64;
    // Across 6 fixed input bits x 73,536 output pairs (441,216 pairs) at N=512,
    // std dev is 1/sqrt(512) = 0.0442; expected avg ~0.035, 5-sigma max ceiling < 0.30.
    let passed = samples >= 64 && max_corr < 0.30 && avg_corr < 0.06;
    BicResult {
        max_abs_correlation: max_corr,
        avg_abs_correlation: avg_corr,
        passed,
    }
}

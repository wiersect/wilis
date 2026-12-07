//! Unified 8-part cryptanalysis audit runner and formatted scorecard reporter.

use crate::audit::avalanche::{analyze_avalanche_by_round, analyze_bic, BicResult, RoundAvalanche};
use crate::audit::key_sensitivity::{
    analyze_kem_cca2, analyze_pq_protocols, analyze_related_key_sensitivity, KemAuditResult,
    KeySensitivityResult, PqProtocolAuditResult,
};
use crate::audit::randomness::{analyze_keystream_randomness, RandomnessMetrics};
use crate::audit::sbox_analysis::{analyze_chi5_sbox, SboxMetrics};
use crate::audit::timing::{analyze_timing_and_engine, TimingAndEngineAuditResult};

/// Complete scientific cryptanalysis summary for `Wilis`.
#[derive(Debug, Clone)]
pub struct AuditSummary {
    pub round_avalanche: Vec<RoundAvalanche>,
    pub first_full_diffusion_round: Option<usize>,
    pub bic: BicResult,
    pub sbox: SboxMetrics,
    pub randomness: RandomnessMetrics,
    pub key_sensitivity: KeySensitivityResult,
    pub kem_cca2: KemAuditResult,
    pub pq_protocols: PqProtocolAuditResult,
    pub timing_and_engine: TimingAndEngineAuditResult,
    pub overall_pass: bool,
}

/// Runs the complete 8-part cryptanalysis, statistical randomness, and timing audit battery.
pub fn run_full_audit() -> AuditSummary {
    let round_avalanche = analyze_avalanche_by_round();
    let first_full_diffusion_round = round_avalanche
        .iter()
        .find(|r| r.full_diffusion)
        .map(|r| r.rounds);
    let bic = analyze_bic(512);
    let sbox = analyze_chi5_sbox();
    let randomness = analyze_keystream_randomness(131_072);
    let key_sensitivity = analyze_related_key_sensitivity();
    let kem_cca2 = analyze_kem_cca2(8);
    let pq_protocols = analyze_pq_protocols();
    let timing_and_engine = analyze_timing_and_engine();

    let full_round_ok = round_avalanche
        .last()
        .map(|r| r.full_diffusion)
        .unwrap_or(false);
    let overall_pass = full_round_ok
        && bic.passed
        && sbox.passed
        && randomness.all_passed
        && key_sensitivity.passed
        && kem_cca2.passed
        && pq_protocols.passed
        && timing_and_engine.passed;

    AuditSummary {
        round_avalanche,
        first_full_diffusion_round,
        bic,
        sbox,
        randomness,
        key_sensitivity,
        kem_cca2,
        pq_protocols,
        timing_and_engine,
        overall_pass,
    }
}

/// Formats an [`AuditSummary`] into a readable terminal report.
pub fn format_audit_report(summary: &AuditSummary) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "=== Wilis v{} Cryptanalysis & Security Audit Report ===\n\n",
        env!("CARGO_PKG_VERSION")
    ));

    out.push_str("[1/8] Round-by-Round Strict Avalanche Criterion (384-bit state)\n");
    for r in &summary.round_avalanche {
        if r.rounds <= 4 || r.rounds == 8 || r.rounds == 12 || r.rounds == 16 {
            out.push_str(&format!(
                "  Round {:2}: avg {:6.2}/384 bits ({:5.2}%), range [{:3}..{:3}] {}\n",
                r.rounds,
                r.avg_bits_flipped,
                r.avg_percent,
                r.min_bits,
                r.max_bits,
                if r.full_diffusion { "[FULL DIFFUSION]" } else { "" }
            ));
        }
    }
    if let Some(first_r) = summary.first_full_diffusion_round {
        out.push_str(&format!(
            "  -> Full diffusion achieved at Round {first_r} (security margin: {} extra rounds in data phase, {} in full phase)\n\n",
            12usize.saturating_sub(first_r),
            16usize.saturating_sub(first_r)
        ));
    }

    out.push_str("[2/8] Bit Independence Criterion (BIC, 6 input bits x 512 trials x 73,536 bit pairs)\n");
    out.push_str(&format!(
        "  Max |corr| : {:.4} | Avg |corr| : {:.4} -> {}\n\n",
        summary.bic.max_abs_correlation,
        summary.bic.avg_abs_correlation,
        if summary.bic.passed { "PASS" } else { "FAIL" }
    ));

    out.push_str("[3/8] Bitsliced Chi-5 S-Box Cryptanalysis (Exact DDT & LAT)\n");
    out.push_str(&format!(
        "  Bijective  : {} | Diff Uniformity : {} | Max Linear Bias : {} | Nonlinearity : {} -> {}\n",
        summary.sbox.is_bijective,
        summary.sbox.differential_uniformity,
        summary.sbox.max_linear_bias,
        summary.sbox.nonlinearity,
        if summary.sbox.passed { "PASS" } else { "FAIL" }
    ));
    out.push_str("  Note: Paired every round with 64-bit modular ARX carry chains (degree up to 63).\n\n");

    let rnd = &summary.randomness;
    out.push_str(&format!(
        "[4/8] Keystream Statistical Randomness Battery ({} bytes)\n",
        rnd.sample_bytes
    ));
    out.push_str(&format!(
        "  Monobit Ones Ratio : {:.5} (ideal 0.50000) -> {}\n",
        rnd.ones_ratio,
        if rnd.monobit_pass { "PASS" } else { "FAIL" }
    ));
    out.push_str(&format!(
        "  Runs Z-Score       : {:.4}  (< 3.29)       -> {}\n",
        rnd.runs_z_score,
        if rnd.runs_pass { "PASS" } else { "FAIL" }
    ));
    out.push_str(&format!(
        "  Shannon Entropy    : {:.5} bits/byte      -> {}\n",
        rnd.shannon_entropy_bits_per_byte,
        if rnd.entropy_pass { "PASS" } else { "FAIL" }
    ));
    out.push_str(&format!(
        "  Chi-Squared (255df): {:.2}  ([170..350])   -> {}\n",
        rnd.chi_squared,
        if rnd.chi_squared_pass { "PASS" } else { "FAIL" }
    ));
    out.push_str(&format!(
        "  Autocorr (lags1-16): {:.5} (< 0.025)      -> {}\n\n",
        rnd.max_autocorr_lag1_16,
        if rnd.autocorr_pass { "PASS" } else { "FAIL" }
    ));

    out.push_str("[5/8] Related-Key Sensitivity (256 1-bit key flips on WilisAEAD)\n");
    out.push_str(&format!(
        "  Ciphertext Flip    : {:.2}% | Tag Flip : {:.2}% -> {}\n\n",
        summary.key_sensitivity.avg_ct_percent,
        summary.key_sensitivity.avg_tag_percent,
        if summary.key_sensitivity.passed { "PASS" } else { "FAIL" }
    ));

    out.push_str(&format!(
        "[6/8] Post-Quantum WilisKEM CCA2 Check ({} trials + FO Implicit Rejection)\n",
        summary.kem_cca2.trials
    ));
    out.push_str(&format!(
        "  Zero Decap Errors  : {} | Implicit Rejection : {} -> {}\n\n",
        summary.kem_cca2.zero_failures,
        summary.kem_cca2.implicit_rejection_ok,
        if summary.kem_cca2.passed { "PASS" } else { "FAIL" }
    ));

    out.push_str("[7/8] Post-Quantum Protocols (WPKE v2 Multi-Recipient, PQ-PCS Ratchet, WilisPad)\n");
    out.push_str(&format!(
        "  WPKE v2 Multi : {} | PQ-PCS Ratchet : {} | WilisPad : {} -> {}\n\n",
        summary.pq_protocols.wpke_v2_multi_ok,
        summary.pq_protocols.pq_pcs_ratchet_ok,
        summary.pq_protocols.padding_integrity_ok,
        if summary.pq_protocols.passed { "PASS" } else { "FAIL" }
    ));

    let te = &summary.timing_and_engine;
    out.push_str(&format!(
        "[8/8] Empirical Timing (Welch's t-test) & v0.6.0 Engine (SIMD: {})\n",
        te.simd_backend
    ));
    out.push_str(&format!(
        "  ct_eq |t| : {:.3} (< 12.0) | NTT==Schoolbook : {} | SIMD4x : {} | SIV : {} | SLH : {} -> {}\n\n",
        te.welch_t_stat.abs(),
        te.ntt_exact_ok,
        te.simd_exact_ok,
        te.siv_misuse_ok,
        te.slh_stateless_ok,
        if te.passed { "PASS" } else { "FAIL" }
    ));

    out.push_str(&format!(
        "OVERALL CRYPTOGRAPHIC AUDIT: {}\n",
        if summary.overall_pass { "ALL CHECKS PASSED" } else { "ATTENTION REQUIRED" }
    ));
    out
}

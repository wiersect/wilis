//! Comprehensive regression test suite for all v0.7.1 security, cryptographic,
//! protocol, filesystem, FFI, and CLI hardening fixes.

use std::fs::{self, File};
use std::io::Cursor;
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;

use wilis::archive::{decrypt_directory_v2_with_key, encrypt_directory_v2_with_key};
use wilis::cli::args::parse_args;
use wilis::error::WilisError;
use wilis::hash::tree_hash::{build_chunk_proof, tree_hash, verify_chunk_proof, TREE_CHUNK_BYTES};
use wilis::kdf::KdfParams;
use wilis::kem::keygen as kem_keygen;
use wilis::mac::mac;
use wilis::net::{recv_file_over_tcp, send_file_over_tcp_persisted};
use wilis::protocols::pake::{
    pake_client_finish, pake_client_start, pake_server_finish, pake_server_respond,
    PakeClientFinish, PAKE_MASKED_PK_BYTES,
};
use wilis::protocols::totp::{decode_base32, generate_hotp, generate_totp_at};
use wilis::protocols::vss::{vss_combine, vss_split, vss_verify_share};
use wilis::ratchet::{load_pq_session_with_params, save_pq_session, PqRatchetSession};
use wilis::sign::{SigningKey, SlhSecretKey, SlhSignature, SLH_SIG_BYTES};
use wilis::stream::{encrypt_stream_with_key, DEFAULT_CHUNK_SIZE};
use wilis::utils::stego::{generate_blank_bmp, stego_embed, stego_extract};
use wilis::vault::{create_deniable_container, open_deniable_container};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn fresh_temp_dir(tag: &str) -> PathBuf {
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "wilis_v071_reg_{}_{}_{}",
        tag,
        std::process::id(),
        seq
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

#[test]
fn slh_v071_hypertree_h64_roundtrip_and_tamper() {
    assert_eq!(SLH_SIG_BYTES, 40_997);
    let (sk, pk) = SlhSecretKey::generate().expect("slh keygen");
    let msg = b"wilis-v071-h64-stateless-signature";
    let sig = sk.sign(msg).expect("slh sign");
    let raw = sig.to_bytes();
    assert_eq!(raw.len(), SLH_SIG_BYTES);

    let parsed = SlhSignature::from_bytes(&raw).expect("slh sig parse");
    assert!(pk.verify(msg, &parsed));
    assert!(!pk.verify(b"wilis-v071-tampered", &parsed));

    let mut bad = raw.clone();
    bad[SLH_SIG_BYTES - 1] ^= 0x01;
    let bad_parsed = SlhSignature::from_bytes(&bad).expect("parse mutated sig");
    assert!(!pk.verify(msg, &bad_parsed));
}

#[test]
fn pake_v071_headerless_uniform_and_no_password_oracle() {
    assert_eq!(PAKE_MASKED_PK_BYTES, 3_104);
    let ctx = b"wilis-v071-pake-ctx";

    // Wrong password MUST NOT cause server early-abort; fails only at key confirmation
    let (cli_state_bad, hello_bad) =
        pake_client_start(b"correct-horse", ctx, KdfParams::FAST_TEST).expect("client start");
    assert_eq!(hello_bad.masked_pk.len(), PAKE_MASKED_PK_BYTES);

    let (srv_state_bad, srv_hello_bad) =
        pake_server_respond(b"wrong-horse", ctx, &hello_bad)
            .expect("wrong-password responder must not expose early-abort oracle");
    assert!(matches!(
        pake_client_finish(cli_state_bad, &srv_hello_bad),
        Err(WilisError::AuthenticationFailed)
    ));
    assert!(matches!(
        pake_server_finish(srv_state_bad, &PakeClientFinish { client_confirm: [0u8; 32] }),
        Err(WilisError::AuthenticationFailed)
    ));

    // Matching password completes full mutual PAKE
    let (cli_state, hello) =
        pake_client_start(b"shared-secret-v071", ctx, KdfParams::FAST_TEST).expect("client start");
    let (srv_state, srv_hello) =
        pake_server_respond(b"shared-secret-v071", ctx, &hello).expect("server respond");
    let (cli_key, cli_finish) =
        pake_client_finish(cli_state, &srv_hello).expect("client finish");
    let srv_key = pake_server_finish(srv_state, &cli_finish).expect("server finish");
    assert_eq!(cli_key.as_bytes(), srv_key.as_bytes());
}

#[test]
fn net_v071_persisted_send_commits_sk_before_wire_tx() {
    let dir = fresh_temp_dir("net_persist");
    let src_file = dir.join("payload.bin");
    let out_dir = dir.join("recv_out");
    let payload = b"wilis-v071-pre-tx-persist-payload".repeat(128);
    fs::write(&src_file, &payload).expect("write payload");

    let (mut init_sk, init_vk) = SigningKey::generate(3).expect("sign keygen");
    let (resp_sk, resp_pk) = kem_keygen().expect("kem keygen");
    let ctx = b"wnet-v071-persist";

    // Case 1: Successful persist callback observes advanced leaf BEFORE handshake completes
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind listener");
    let addr = listener.local_addr().expect("local addr").to_string();
    let out_dir_srv = out_dir.clone();
    let resp_sk_srv = resp_sk.clone();
    let init_vk_srv = init_vk.clone();
    let srv = thread::spawn(move || {
        recv_file_over_tcp(&listener, &out_dir_srv, &resp_sk_srv, &init_vk_srv, ctx)
    });

    let before_rem = init_sk.remaining_signatures();
    let persisted = Arc::new(AtomicBool::new(false));
    let persisted_cb = Arc::clone(&persisted);
    let sent = send_file_over_tcp_persisted(
        &addr,
        &src_file,
        &mut init_sk,
        &resp_pk,
        ctx,
        |updated_sk| {
            assert_eq!(updated_sk.remaining_signatures(), before_rem - 1);
            persisted_cb.store(true, Ordering::SeqCst);
            Ok(())
        },
    )
    .expect("persisted send");
    assert!(persisted.load(Ordering::SeqCst));
    assert_eq!(sent.bytes_sent, payload.len() as u64);

    let recv = srv.join().expect("server thread").expect("recv summary");
    assert_eq!(recv.bytes_received, payload.len() as u64);
    assert_eq!(fs::read(&recv.saved_path).expect("read received"), payload);

    // Case 2: Failing persist callback aborts BEFORE sending handshake bytes over the wire
    let listener2 = TcpListener::bind("127.0.0.1:0").expect("bind listener2");
    let addr2 = listener2.local_addr().expect("local addr2").to_string();
    let out_dir_srv2 = dir.join("recv_out_fail");
    let srv2 = thread::spawn(move || {
        recv_file_over_tcp(&listener2, &out_dir_srv2, &resp_sk, &init_vk, ctx)
    });

    let send_err = send_file_over_tcp_persisted(
        &addr2,
        &src_file,
        &mut init_sk,
        &resp_pk,
        ctx,
        |_| Err(WilisError::InvalidFormat("simulated persist failure".into())),
    );
    assert!(send_err.is_err());
    let recv_err = srv2.join().expect("server2 thread");
    assert!(recv_err.is_err());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn vss_v071_malicious_dealer_degree_proof_and_threshold_check() {
    let secret = b"v071-verifiable-secret-32-bytes!";
    let (commit, shares) = vss_split(secret, 5, 3).expect("vss split");

    for s in &shares {
        assert!(vss_verify_share(&commit, s));
    }
    assert_eq!(vss_combine(&commit, &shares[0..3]).expect("combine"), secret);

    // Fewer than threshold shares MUST be rejected
    assert!(vss_combine(&commit, &shares[0..2]).is_err());

    // Tampered degree-consistency polynomial response (cheating dealer) MUST fail verification
    let mut bad_commit = commit.clone();
    bad_commit.poly_responses[0] ^= 0x01;
    assert!(!vss_verify_share(&bad_commit, &shares[0]));
    assert!(matches!(
        vss_combine(&bad_commit, &shares[0..3]),
        Err(WilisError::AuthenticationFailed)
    ));

    // Tampered per-share mask evaluation MUST fail Merkle + proof verification
    let mut bad_share = shares[1].clone();
    bad_share.mask_evals[0] ^= 0x80;
    assert!(!vss_verify_share(&commit, &bad_share));
}

#[test]
fn pq_ratchet_v071_prev_epoch_window_glare_and_kdf_preservation() {
    let (mut init_sk, init_vk) = SigningKey::generate(3).expect("sign keygen");
    let (resp_sk, resp_pk) = kem_keygen().expect("kem keygen");
    let ctx = b"pq-ratchet-v071";

    // 1. Bounded prev_inner window decrypts in-flight epoch-0 message after local rekey to epoch 1
    let (mut alice, init_pkt) =
        PqRatchetSession::initiate_handshake(&mut init_sk, &resp_pk, ctx).expect("initiate");
    let mut bob =
        PqRatchetSession::accept_handshake(&resp_sk, &init_vk, &init_pkt, ctx).expect("accept");

    let in_flight = bob.encrypt_next(b"late-epoch-0-msg", b"hdr");
    let rk_a = alice.initiate_rekey().expect("alice rekey");
    assert_eq!(alice.epoch(), 1);

    let pt = alice.decrypt_packet(&in_flight, b"hdr").expect("prev_inner decrypt");
    assert_eq!(pt, b"late-epoch-0-msg");
    assert!(matches!(
        alice.decrypt_packet(&in_flight, b"hdr"),
        Err(WilisError::AuthenticationFailed)
    ));
    bob.accept_rekey(&rk_a).expect("bob accept rekey");
    assert_eq!(bob.epoch(), 1);

    // 2. Simultaneous rekey glare deterministically converges both peers
    let (mut a2, init2) =
        PqRatchetSession::initiate_handshake(&mut init_sk, &resp_pk, ctx).expect("initiate2");
    let mut b2 =
        PqRatchetSession::accept_handshake(&resp_sk, &init_vk, &init2, ctx).expect("accept2");

    let glare_a = a2.initiate_rekey().expect("a2 rekey");
    let glare_b = b2.initiate_rekey().expect("b2 rekey");
    assert_eq!(a2.epoch(), 1);
    assert_eq!(b2.epoch(), 1);

    a2.accept_rekey(&glare_b).expect("a2 resolve glare");
    b2.accept_rekey(&glare_a).expect("b2 resolve glare");

    let m1 = a2.encrypt_next(b"after-glare-a-to-b", b"g");
    assert_eq!(b2.decrypt_packet(&m1, b"g").expect("b2 dec"), b"after-glare-a-to-b");
    let m2 = b2.encrypt_next(b"after-glare-b-to-a", b"g");
    assert_eq!(a2.decrypt_packet(&m2, b"g").expect("a2 dec"), b"after-glare-b-to-a");

    // 3. Persistent WRST preserves KdfParams and WPQS v2 prev_inner window across reload
    let dir = fresh_temp_dir("ratchet_kdf");
    let state_path = dir.join("alice.wrst");
    let custom_params = KdfParams {
        memory_blocks: 128,
        passes: 3,
    };
    save_pq_session(&state_path, &alice, b"ratchet-pw", None, custom_params).expect("save");
    let (mut reloaded, loaded_params) =
        load_pq_session_with_params(&state_path, b"ratchet-pw", None).expect("load");
    assert_eq!(loaded_params, custom_params);
    assert_eq!(reloaded.epoch(), 1);

    let m3 = bob.encrypt_next(b"post-reload-msg", b"r");
    assert_eq!(reloaded.decrypt_packet(&m3, b"r").expect("reloaded dec"), b"post-reload-msg");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn archive_v071_wdir_v2_dry_run_atomicity_and_dot_dir() {
    let root = fresh_temp_dir("wdir_v2");
    let src_dir = root.join("src");
    fs::create_dir_all(src_dir.join("sub")).expect("create sub");
    fs::write(src_dir.join("alpha.txt"), b"alpha-content").expect("write alpha");
    fs::write(src_dir.join("sub").join("beta.bin"), b"beta-content-1234").expect("write beta");

    let key = [0x5Au8; 32];
    let arc_path = root.join("archive.wdir");
    encrypt_directory_v2_with_key(&key, &src_dir, &arc_path, b"dir-aad", true).expect("enc dir");

    // Destination with a dot in its directory name (`backup.d`) must extract cleanly via same-FS staging
    let dot_dest = root.join("backup.d");
    let count =
        decrypt_directory_v2_with_key(&key, &arc_path, &dot_dest, b"dir-aad").expect("dec dir");
    assert_eq!(count, 2);
    assert_eq!(fs::read(dot_dest.join("alpha.txt")).expect("read alpha"), b"alpha-content");
    assert_eq!(
        fs::read(dot_dest.join("sub").join("beta.bin")).expect("read beta"),
        b"beta-content-1234"
    );
    // Staging files must be completely cleaned up
    for entry in fs::read_dir(&root).expect("read root") {
        let name = entry.expect("dir entry").file_name().to_string_lossy().into_owned();
        assert!(
            !name.starts_with(".wilis-stage-"),
            "staging file leaked: {name}"
        );
    }

    // Malformed WDIR v2 archive with case-insensitive collision on entry #2 MUST fail in dry-run
    // BEFORE creating entry #1 (`good.txt`) in `bad_dest`
    let mut raw_wdir = Vec::new();
    raw_wdir.extend_from_slice(b"WDIR");
    raw_wdir.push(2u8); // WDIR v2
    raw_wdir.push(0u8); // flags
    raw_wdir.extend_from_slice(&2u64.to_le_bytes()); // 2 entries
    for (name, body) in [(b"good.txt", b"hello"), (b"GOOD.TXT", b"world")] {
        raw_wdir.push(0u8); // KIND_FILE
        raw_wdir.push(0u8); // mode_flags
        raw_wdir.extend_from_slice(&(name.len() as u32).to_le_bytes());
        raw_wdir.extend_from_slice(name);
        raw_wdir.extend_from_slice(&(body.len() as u64).to_le_bytes());
        raw_wdir.extend_from_slice(body);
    }

    let bad_arc = root.join("bad_collision.wdir");
    {
        let mut reader = Cursor::new(&raw_wdir);
        let mut writer = File::create(&bad_arc).expect("create bad_arc");
        encrypt_stream_with_key(&key, &mut reader, &mut writer, b"bad", DEFAULT_CHUNK_SIZE)
            .expect("encrypt synthetic WDIR v2");
    }

    let bad_dest = root.join("untouched_dest");
    assert!(decrypt_directory_v2_with_key(&key, &bad_arc, &bad_dest, b"bad").is_err());
    assert!(
        !bad_dest.exists(),
        "dry-run pre-validation must reject conflicting archive before touching dest_dir"
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn totp_v071_rfc4226_offset_and_strict_base32() {
    assert_eq!(decode_base32("MZXW6===").expect("valid padded base32"), b"foo");
    assert_eq!(decode_base32("mzxw6").expect("valid unpadded base32"), b"foo");

    // Invalid quantum lengths {1, 3, 6}, bad padding, data-after-padding, non-zero trailing bits
    assert!(decode_base32("A").is_err());
    assert!(decode_base32("ABC").is_err());
    assert!(decode_base32("ABCDEF").is_err());
    assert!(decode_base32("MZXW6==").is_err());
    assert!(decode_base32("MZXW6=AA").is_err());
    assert!(decode_base32("MZXW7===").is_err());

    // RFC 4226 0x0F dynamic truncation matches exact MAC output for 32-byte key
    let key = [0x3Cu8; 32];
    let counter = 56_789_012u64;
    let tag = mac(&key, &counter.to_be_bytes());
    let offset = (tag[31] & 0x0F) as usize;
    let bin = (((tag[offset] & 0x7F) as u32) << 24)
        | ((tag[offset + 1] as u32) << 16)
        | ((tag[offset + 2] as u32) << 8)
        | (tag[offset + 3] as u32);
    let expected = format!("{:06}", bin % 1_000_000);
    assert_eq!(generate_hotp(&key, counter, 6).expect("hotp"), expected);

    let (totp, rem) = generate_totp_at(&key, counter * 30 + 7, 30, 6).expect("totp");
    assert_eq!(totp, expected);
    assert_eq!(rem, 23);
}

#[test]
fn stego_v071_bmp_scanline_padding_and_sparse_scatter() {
    // Width = 5, 24-bit RGB -> 15 active bytes/row + 1 padding byte/row (stride = 16)
    let width = 5u32;
    let height = 64u32;
    let cover = generate_blank_bmp(width, height);
    let key = [0x91u8; 32];
    let payload = b"v071-stego-respects-bmp-4byte-scanline-padding!";

    let stego = stego_embed(&cover, &key, payload).expect("stego embed");
    for row in 0..(height as usize) {
        let pad_idx = 54 + row * 16 + 15;
        assert_eq!(stego[pad_idx], 0, "BMP row {row} padding byte must remain untouched");
    }
    assert_eq!(stego_extract(&stego, &key).expect("stego extract"), payload);

    // Malformed BMP (invalid DIB header size < 40) MUST be rejected
    let mut bad_bmp = cover.clone();
    bad_bmp[14..18].copy_from_slice(&12u32.to_le_bytes());
    assert!(stego_embed(&bad_bmp, &key, b"hi").is_err());
    assert!(stego_extract(&bad_bmp, &key).is_err());
}

#[test]
fn deniable_v071_jittered_hidden_offset() {
    let outer_pt = b"outer decoy volume payload";
    let hidden_pt = b"hidden real volume secret at jittered offset";
    let blob = create_deniable_container(
        16_384,
        b"outer-pass-v071",
        outer_pt,
        b"hidden-pass-v071",
        hidden_pt,
        KdfParams::FAST_TEST,
    )
    .expect("create deniable container");
    assert_eq!(blob.len(), 16_384);

    let (is_hidden_out, pt_out) =
        open_deniable_container(&blob, b"outer-pass-v071", KdfParams::FAST_TEST)
            .expect("open outer");
    assert!(!is_hidden_out);
    assert_eq!(pt_out, outer_pt);

    let (is_hidden_in, pt_in) =
        open_deniable_container(&blob, b"hidden-pass-v071", KdfParams::FAST_TEST)
            .expect("open hidden");
    assert!(is_hidden_in);
    assert_eq!(pt_in, hidden_pt);

    assert!(matches!(
        open_deniable_container(&blob, b"wrong-pass-v071", KdfParams::FAST_TEST),
        Err(WilisError::AuthenticationFailed)
    ));
}

#[test]
fn tree_hash_v071_simd_4x_and_chunk_proofs() {
    // 41 chunks (> 16 KiB) exercises 4-way SIMD leaves, 4-way SIMD internal parents, and odd tails
    let len = 40 * TREE_CHUNK_BYTES + 123;
    let data: Vec<u8> = (0..len).map(|i| ((i * 31 + 17) & 0xFF) as u8).collect();
    let root = tree_hash(&data);

    for chunk_idx in [0u64, 3, 4, 17, 40] {
        let (proof_root, chunk, proof) =
            build_chunk_proof(&data, chunk_idx).expect("build chunk proof");
        assert_eq!(proof_root, root);
        assert!(verify_chunk_proof(&root, &chunk, &proof));

        let mut tampered = chunk.clone();
        tampered[0] ^= 0x01;
        assert!(!verify_chunk_proof(&root, &tampered, &proof));
    }
}

#[test]
fn cli_v071_args_duplicate_irrelevant_and_debug_redaction() {
    let to_vec = |s: &[&str]| s.iter().map(|x| x.to_string()).collect::<Vec<_>>();

    // Duplicate flags rejected
    assert!(parse_args(&to_vec(&["hash", "--file", "a", "--file", "b"])).is_err());
    assert!(parse_args(&to_vec(&["encrypt-text", "--pass", "p1", "--pass", "p2", "hi"])).is_err());

    // Irrelevant flags rejected
    assert!(parse_args(&to_vec(&["hash", "--file", "a", "--armor"])).is_err());
    assert!(parse_args(&to_vec(&["decrypt-text", "--pass", "p", "--armor", "blob"])).is_err());

    // Debug formatting redacts secret fields
    let cmd = parse_args(&to_vec(&[
        "encrypt-text",
        "--pass",
        "super-secret-pass-v071",
        "super-secret-msg-v071",
    ]))
    .expect("parse encrypt-text");
    let dbg = format!("{cmd:?}");
    assert!(dbg.contains("[REDACTED]"));
    assert!(!dbg.contains("super-secret-pass-v071"));
    assert!(!dbg.contains("super-secret-msg-v071"));
}

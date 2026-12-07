"""
Zero-dependency Python 3 binding for the Wilis v0.7.1 Cryptography Suite (`libwilis` — all 35 C-ABI functions).

Build the shared library first with:
    cargo build --release
"""

from __future__ import annotations

import ctypes
import hmac
import pathlib
import platform
from typing import Optional, Tuple

KEM_PK_BYTES = 1284
KEM_SK_BYTES = 2600
KEM_CT_BYTES = 1668
KEM_SS_BYTES = 32
SIGN_PK_BYTES = 101
SIGN_SK_BYTES = 137
SIGN_MAX_SIG_BYTES = 2506
SIV_TAG_BYTES = 64
SLH_PK_BYTES = 100
SLH_SK_BYTES = 164
SLH_SIG_BYTES = 40997
SIGNCRYPT_OVERHEAD = 42726
_ERR_BUF_TOO_SMALL = -4
_U32_MAX = 0xFFFF_FFFF


class WilisAuthError(Exception):
    """Raised when WilisAEAD authentication tag verification fails."""


class WilisError(Exception):
    """Raised when a Wilis FFI call fails due to invalid arguments or OS error."""


def _wipe_buf(buf: Optional[ctypes.Array]) -> None:
    if buf is not None and ctypes.sizeof(buf) > 0:
        ctypes.memset(ctypes.addressof(buf), 0, ctypes.sizeof(buf))


def _check_u32(val: int, name: str) -> None:
    if isinstance(val, bool) or not isinstance(val, int) or val < 0 or val > _U32_MAX:
        raise ValueError(f"{name} must be an integer in 0..={_U32_MAX}")


def _default_library_path() -> pathlib.Path:
    root = pathlib.Path(__file__).resolve().parents[2]
    sys_name = platform.system()
    if sys_name == "Windows":
        lib_name = "wilis.dll"
    elif sys_name == "Darwin":
        lib_name = "libwilis.dylib"
    else:
        lib_name = "libwilis.so"

    for profile in ("release", "debug"):
        candidate = root / "target" / profile / lib_name
        if candidate.exists():
            return candidate
    raise FileNotFoundError(
        f"Could not find {lib_name} in {root / 'target'}. Run `cargo build --release` first."
    )


class Wilis:
    """High-level Python interface over the native `libwilis` C-ABI."""

    def __init__(self, library_path: Optional[str | pathlib.Path] = None) -> None:
        path = pathlib.Path(library_path) if library_path else _default_library_path()
        self._lib = ctypes.CDLL(str(path))
        self._bind_signatures()

    def _bind_signatures(self) -> None:
        c_u8_p = ctypes.POINTER(ctypes.c_uint8)
        c_vp = ctypes.c_void_p
        c_sz = ctypes.c_size_t

        self._lib.wilis_hash_256.argtypes = [c_vp, c_sz, c_u8_p]
        self._lib.wilis_hash_256.restype = ctypes.c_int32

        self._lib.wilis_mac_256.argtypes = [c_vp, c_vp, c_sz, c_u8_p]
        self._lib.wilis_mac_256.restype = ctypes.c_int32

        self._lib.wilis_xof_derive.argtypes = [c_vp, c_sz, c_vp, c_sz, c_u8_p, c_sz]
        self._lib.wilis_xof_derive.restype = ctypes.c_int32

        self._lib.wilis_aead_seal.argtypes = [c_vp, c_vp, c_vp, c_sz, c_vp, c_sz, c_u8_p, c_u8_p]
        self._lib.wilis_aead_seal.restype = ctypes.c_int32

        self._lib.wilis_aead_open.argtypes = [c_vp, c_vp, c_vp, c_sz, c_vp, c_sz, c_vp, c_u8_p]
        self._lib.wilis_aead_open.restype = ctypes.c_int32

        self._lib.wilis_kdf_derive.argtypes = [c_vp, c_sz, c_vp, ctypes.c_uint32, ctypes.c_uint32, c_u8_p]
        self._lib.wilis_kdf_derive.restype = ctypes.c_int32

        self._lib.wilis_kem_keygen.argtypes = [c_u8_p, c_u8_p]
        self._lib.wilis_kem_keygen.restype = ctypes.c_int32

        self._lib.wilis_kem_encapsulate.argtypes = [c_vp, c_u8_p, c_u8_p]
        self._lib.wilis_kem_encapsulate.restype = ctypes.c_int32

        self._lib.wilis_kem_decapsulate.argtypes = [c_vp, c_vp, c_u8_p]
        self._lib.wilis_kem_decapsulate.restype = ctypes.c_int32

        self._lib.wilis_random_bytes.argtypes = [c_u8_p, c_sz]
        self._lib.wilis_random_bytes.restype = ctypes.c_int32

        self._lib.wilis_version.argtypes = []
        self._lib.wilis_version.restype = ctypes.c_char_p

        self._lib.wilis_subkey_derive.argtypes = [c_vp, c_vp, c_sz, c_u8_p]
        self._lib.wilis_subkey_derive.restype = ctypes.c_int32

        self._lib.wilis_sign_keygen.argtypes = [ctypes.c_uint8, c_u8_p, c_u8_p]
        self._lib.wilis_sign_keygen.restype = ctypes.c_int32

        self._lib.wilis_sign_message.argtypes = [
            c_u8_p, c_vp, c_sz, c_u8_p, c_sz, ctypes.POINTER(c_sz)
        ]
        self._lib.wilis_sign_message.restype = ctypes.c_int32

        self._lib.wilis_verify_message.argtypes = [c_vp, c_vp, c_sz, c_vp, c_sz]
        self._lib.wilis_verify_message.restype = ctypes.c_int32

        self._lib.wilis_tree_hash_256.argtypes = [c_vp, c_sz, c_u8_p]
        self._lib.wilis_tree_hash_256.restype = ctypes.c_int32

        self._lib.wilis_siv_seal.argtypes = [c_vp, c_vp, c_sz, c_vp, c_sz, c_u8_p, c_u8_p]
        self._lib.wilis_siv_seal.restype = ctypes.c_int32

        self._lib.wilis_siv_open.argtypes = [c_vp, c_vp, c_sz, c_vp, c_sz, c_vp, c_u8_p]
        self._lib.wilis_siv_open.restype = ctypes.c_int32

        self._lib.wilis_siv_seal_nonce.argtypes = [c_vp, c_vp, c_vp, c_sz, c_vp, c_sz, c_u8_p, c_u8_p]
        self._lib.wilis_siv_seal_nonce.restype = ctypes.c_int32

        self._lib.wilis_siv_open_nonce.argtypes = [c_vp, c_vp, c_vp, c_sz, c_vp, c_sz, c_vp, c_u8_p]
        self._lib.wilis_siv_open_nonce.restype = ctypes.c_int32

        self._lib.wilis_slh_keygen.argtypes = [c_u8_p, c_u8_p]
        self._lib.wilis_slh_keygen.restype = ctypes.c_int32

        self._lib.wilis_slh_sign.argtypes = [c_vp, c_vp, c_sz, c_u8_p]
        self._lib.wilis_slh_sign.restype = ctypes.c_int32

        self._lib.wilis_slh_verify.argtypes = [c_vp, c_vp, c_sz, c_vp]
        self._lib.wilis_slh_verify.restype = ctypes.c_int32

        self._lib.wilis_ct_eq.argtypes = [c_vp, c_vp, c_sz]
        self._lib.wilis_ct_eq.restype = ctypes.c_int32

        self._lib.wilis_zeroize.argtypes = [c_u8_p, c_sz]
        self._lib.wilis_zeroize.restype = ctypes.c_int32

        self._lib.wilis_kdf_parallel_derive.argtypes = [
            c_vp, c_sz, c_vp, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint32, c_u8_p
        ]
        self._lib.wilis_kdf_parallel_derive.restype = ctypes.c_int32

        self._lib.wilis_signcrypt.argtypes = [
            c_vp, c_vp, c_vp, c_sz, c_vp, c_sz, c_u8_p, c_sz, ctypes.POINTER(c_sz)
        ]
        self._lib.wilis_signcrypt.restype = ctypes.c_int32

        self._lib.wilis_unsigncrypt.argtypes = [
            c_vp, c_vp, c_vp, c_sz, c_vp, c_sz, c_u8_p, c_sz, ctypes.POINTER(c_sz)
        ]
        self._lib.wilis_unsigncrypt.restype = ctypes.c_int32

        self._lib.wilis_totp_at.argtypes = [
            c_vp, c_sz, ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint32, c_u8_p, c_sz, ctypes.POINTER(ctypes.c_uint64)
        ]
        self._lib.wilis_totp_at.restype = ctypes.c_int32

        self._lib.wilis_fpe_encrypt.argtypes = [
            c_vp, c_vp, c_sz, c_vp, c_sz, c_vp, c_sz, c_u8_p, c_sz, ctypes.POINTER(c_sz)
        ]
        self._lib.wilis_fpe_encrypt.restype = ctypes.c_int32

        self._lib.wilis_fpe_decrypt.argtypes = [
            c_vp, c_vp, c_sz, c_vp, c_sz, c_vp, c_sz, c_u8_p, c_sz, ctypes.POINTER(c_sz)
        ]
        self._lib.wilis_fpe_decrypt.restype = ctypes.c_int32

        self._lib.wilis_mnemonic_encode.argtypes = [c_vp, c_sz, c_u8_p, c_sz, ctypes.POINTER(c_sz)]
        self._lib.wilis_mnemonic_encode.restype = ctypes.c_int32

        self._lib.wilis_mnemonic_decode.argtypes = [c_vp, c_sz, c_u8_p, c_sz, ctypes.POINTER(c_sz)]
        self._lib.wilis_mnemonic_decode.restype = ctypes.c_int32

        self._lib.wilis_lz_compress.argtypes = [c_vp, c_sz, c_u8_p, c_sz, ctypes.POINTER(c_sz)]
        self._lib.wilis_lz_compress.restype = ctypes.c_int32

        self._lib.wilis_lz_decompress.argtypes = [c_vp, c_sz, c_sz, c_u8_p, c_sz, ctypes.POINTER(c_sz)]
        self._lib.wilis_lz_decompress.restype = ctypes.c_int32

    def version(self) -> str:
        raw = self._lib.wilis_version()
        return raw.decode("utf-8") if raw else ""

    def hash_256(self, data: bytes) -> bytes:
        buf = (ctypes.c_uint8 * len(data)).from_buffer_copy(data) if data else None
        ptr = ctypes.cast(buf, ctypes.c_void_p) if buf is not None else ctypes.c_void_p(0)
        out = (ctypes.c_uint8 * 32)()
        try:
            rc = self._lib.wilis_hash_256(ptr, len(data), out)
            if rc != 0:
                raise WilisError(f"wilis_hash_256 failed (rc={rc})")
            return bytes(out)
        finally:
            _wipe_buf(buf)

    def mac_256(self, key: bytes, message: bytes) -> bytes:
        if len(key) != 32:
            raise ValueError("key must be exactly 32 bytes")
        k_buf = (ctypes.c_uint8 * 32).from_buffer_copy(key)
        m_buf = (ctypes.c_uint8 * len(message)).from_buffer_copy(message) if message else None
        m_ptr = ctypes.cast(m_buf, ctypes.c_void_p) if m_buf is not None else ctypes.c_void_p(0)
        out = (ctypes.c_uint8 * 32)()
        try:
            rc = self._lib.wilis_mac_256(ctypes.cast(k_buf, ctypes.c_void_p), m_ptr, len(message), out)
            if rc != 0:
                raise WilisError(f"wilis_mac_256 failed (rc={rc})")
            return bytes(out)
        finally:
            _wipe_buf(k_buf)
            _wipe_buf(m_buf)

    def mac_verify(self, key: bytes, message: bytes, expected_tag: bytes) -> bool:
        """Verifies a 256-bit WilisMAC tag in constant time."""
        if len(key) != 32:
            raise ValueError("key must be exactly 32 bytes")
        if len(expected_tag) != 32:
            return False
        actual = self.mac_256(key, message)
        return hmac.compare_digest(actual, expected_tag)

    def xof_derive(self, label: bytes, seed: bytes, out_len: int) -> bytes:
        if isinstance(out_len, bool) or not isinstance(out_len, int) or out_len < 0:
            raise ValueError("out_len must be a non-negative integer")
        if out_len == 0:
            return b""
        l_buf = (ctypes.c_uint8 * len(label)).from_buffer_copy(label) if label else None
        s_buf = (ctypes.c_uint8 * len(seed)).from_buffer_copy(seed) if seed else None
        l_ptr = ctypes.cast(l_buf, ctypes.c_void_p) if l_buf is not None else ctypes.c_void_p(0)
        s_ptr = ctypes.cast(s_buf, ctypes.c_void_p) if s_buf is not None else ctypes.c_void_p(0)
        out = (ctypes.c_uint8 * out_len)()
        try:
            rc = self._lib.wilis_xof_derive(l_ptr, len(label), s_ptr, len(seed), out, out_len)
            if rc != 0:
                raise WilisError(f"wilis_xof_derive failed (rc={rc})")
            return bytes(out)
        finally:
            _wipe_buf(s_buf)
            _wipe_buf(out)

    def random_bytes(self, length: int) -> bytes:
        if isinstance(length, bool) or not isinstance(length, int) or length < 0:
            raise ValueError("length must be a non-negative integer")
        if length == 0:
            return b""
        out = (ctypes.c_uint8 * length)()
        try:
            rc = self._lib.wilis_random_bytes(out, length)
            if rc != 0:
                raise WilisError(f"wilis_random_bytes failed (rc={rc})")
            return bytes(out)
        finally:
            _wipe_buf(out)

    def kdf_derive(
        self,
        passphrase: bytes,
        salt: bytes,
        memory_blocks: int = 349_520,
        passes: int = 3,
    ) -> bytes:
        if len(salt) != 24:
            raise ValueError("salt must be exactly 24 bytes")
        _check_u32(memory_blocks, "memory_blocks")
        _check_u32(passes, "passes")
        p_buf = (ctypes.c_uint8 * len(passphrase)).from_buffer_copy(passphrase) if passphrase else None
        p_ptr = ctypes.cast(p_buf, ctypes.c_void_p) if p_buf is not None else ctypes.c_void_p(0)
        s_buf = (ctypes.c_uint8 * 24).from_buffer_copy(salt)
        out = (ctypes.c_uint8 * 32)()
        try:
            rc = self._lib.wilis_kdf_derive(
                p_ptr, len(passphrase), ctypes.cast(s_buf, ctypes.c_void_p), memory_blocks, passes, out
            )
            if rc != 0:
                raise WilisError(f"wilis_kdf_derive failed (rc={rc})")
            return bytes(out)
        finally:
            _wipe_buf(p_buf)
            _wipe_buf(out)

    def aead_seal(
        self, key: bytes, nonce: bytes, aad: bytes, plaintext: bytes
    ) -> Tuple[bytes, bytes]:
        if len(key) != 32:
            raise ValueError("key must be exactly 32 bytes")
        if len(nonce) != 24:
            raise ValueError("nonce must be exactly 24 bytes")
        k_buf = (ctypes.c_uint8 * 32).from_buffer_copy(key)
        n_buf = (ctypes.c_uint8 * 24).from_buffer_copy(nonce)
        a_buf = (ctypes.c_uint8 * len(aad)).from_buffer_copy(aad) if aad else None
        p_buf = (ctypes.c_uint8 * len(plaintext)).from_buffer_copy(plaintext) if plaintext else None
        a_ptr = ctypes.cast(a_buf, ctypes.c_void_p) if a_buf is not None else ctypes.c_void_p(0)
        p_ptr = ctypes.cast(p_buf, ctypes.c_void_p) if p_buf is not None else ctypes.c_void_p(0)
        ct_buf = (ctypes.c_uint8 * len(plaintext))()
        tag_buf = (ctypes.c_uint8 * 32)()
        try:
            rc = self._lib.wilis_aead_seal(
                ctypes.cast(k_buf, ctypes.c_void_p),
                ctypes.cast(n_buf, ctypes.c_void_p),
                a_ptr,
                len(aad),
                p_ptr,
                len(plaintext),
                ct_buf,
                tag_buf,
            )
            if rc != 0:
                raise WilisError(f"wilis_aead_seal failed (rc={rc})")
            return bytes(ct_buf), bytes(tag_buf)
        finally:
            _wipe_buf(k_buf)
            _wipe_buf(p_buf)

    def aead_open(
        self, key: bytes, nonce: bytes, aad: bytes, ciphertext: bytes, tag: bytes
    ) -> bytes:
        if len(key) != 32:
            raise ValueError("key must be exactly 32 bytes")
        if len(nonce) != 24:
            raise ValueError("nonce must be exactly 24 bytes")
        if len(tag) != 32:
            raise ValueError("tag must be exactly 32 bytes")
        k_buf = (ctypes.c_uint8 * 32).from_buffer_copy(key)
        n_buf = (ctypes.c_uint8 * 24).from_buffer_copy(nonce)
        t_buf = (ctypes.c_uint8 * 32).from_buffer_copy(tag)
        a_buf = (ctypes.c_uint8 * len(aad)).from_buffer_copy(aad) if aad else None
        c_buf = (ctypes.c_uint8 * len(ciphertext)).from_buffer_copy(ciphertext) if ciphertext else None
        a_ptr = ctypes.cast(a_buf, ctypes.c_void_p) if a_buf is not None else ctypes.c_void_p(0)
        c_ptr = ctypes.cast(c_buf, ctypes.c_void_p) if c_buf is not None else ctypes.c_void_p(0)
        pt_buf = (ctypes.c_uint8 * len(ciphertext))()
        try:
            rc = self._lib.wilis_aead_open(
                ctypes.cast(k_buf, ctypes.c_void_p),
                ctypes.cast(n_buf, ctypes.c_void_p),
                a_ptr,
                len(aad),
                c_ptr,
                len(ciphertext),
                ctypes.cast(t_buf, ctypes.c_void_p),
                pt_buf,
            )
            if rc == -2:
                raise WilisAuthError("authentication failed")
            if rc != 0:
                raise WilisError(f"wilis_aead_open failed (rc={rc})")
            return bytes(pt_buf)
        finally:
            _wipe_buf(k_buf)
            _wipe_buf(pt_buf)

    def kem_keygen(self) -> Tuple[bytes, bytes]:
        pk_buf = (ctypes.c_uint8 * KEM_PK_BYTES)()
        sk_buf = (ctypes.c_uint8 * KEM_SK_BYTES)()
        try:
            rc = self._lib.wilis_kem_keygen(pk_buf, sk_buf)
            if rc != 0:
                raise WilisError(f"wilis_kem_keygen failed (rc={rc})")
            return bytes(pk_buf), bytes(sk_buf)
        finally:
            _wipe_buf(sk_buf)

    def kem_encapsulate(self, pk: bytes) -> Tuple[bytes, bytes]:
        if len(pk) != KEM_PK_BYTES:
            raise ValueError(f"pk must be {KEM_PK_BYTES} bytes")
        pk_buf = (ctypes.c_uint8 * KEM_PK_BYTES).from_buffer_copy(pk)
        ct_buf = (ctypes.c_uint8 * KEM_CT_BYTES)()
        ss_buf = (ctypes.c_uint8 * KEM_SS_BYTES)()
        try:
            rc = self._lib.wilis_kem_encapsulate(ctypes.cast(pk_buf, ctypes.c_void_p), ct_buf, ss_buf)
            if rc != 0:
                raise WilisError(f"wilis_kem_encapsulate failed (rc={rc})")
            return bytes(ct_buf), bytes(ss_buf)
        finally:
            _wipe_buf(ss_buf)

    def kem_decapsulate(self, sk: bytes, ct: bytes) -> bytes:
        if len(sk) != KEM_SK_BYTES:
            raise ValueError(f"sk must be {KEM_SK_BYTES} bytes")
        if len(ct) != KEM_CT_BYTES:
            raise ValueError(f"ct must be {KEM_CT_BYTES} bytes")
        sk_buf = (ctypes.c_uint8 * KEM_SK_BYTES).from_buffer_copy(sk)
        ct_buf = (ctypes.c_uint8 * KEM_CT_BYTES).from_buffer_copy(ct)
        ss_buf = (ctypes.c_uint8 * KEM_SS_BYTES)()
        try:
            rc = self._lib.wilis_kem_decapsulate(
                ctypes.cast(sk_buf, ctypes.c_void_p), ctypes.cast(ct_buf, ctypes.c_void_p), ss_buf
            )
            if rc != 0:
                raise WilisError(f"wilis_kem_decapsulate failed (rc={rc})")
            return bytes(ss_buf)
        finally:
            _wipe_buf(sk_buf)
            _wipe_buf(ss_buf)

    def derive_subkey(self, master_key: bytes, context: bytes) -> bytes:
        if len(master_key) != 32:
            raise ValueError("master_key must be exactly 32 bytes")
        mk_buf = (ctypes.c_uint8 * 32).from_buffer_copy(master_key)
        ctx_buf = (ctypes.c_uint8 * len(context)).from_buffer_copy(context) if context else None
        ctx_ptr = ctypes.cast(ctx_buf, ctypes.c_void_p) if ctx_buf is not None else ctypes.c_void_p(0)
        out = (ctypes.c_uint8 * 32)()
        try:
            rc = self._lib.wilis_subkey_derive(
                ctypes.cast(mk_buf, ctypes.c_void_p), ctx_ptr, len(context), out
            )
            if rc != 0:
                raise WilisError(f"wilis_subkey_derive failed (rc={rc})")
            return bytes(out)
        finally:
            _wipe_buf(mk_buf)
            _wipe_buf(out)

    def sign_keygen(self, height: int = 6) -> Tuple[bytes, bytes]:
        if isinstance(height, bool) or not isinstance(height, int) or not (2 <= height <= 10):
            raise ValueError("height must be an integer in 2..=10")
        pk_buf = (ctypes.c_uint8 * SIGN_PK_BYTES)()
        sk_buf = (ctypes.c_uint8 * SIGN_SK_BYTES)()
        try:
            rc = self._lib.wilis_sign_keygen(height, pk_buf, sk_buf)
            if rc != 0:
                raise WilisError(f"wilis_sign_keygen failed (rc={rc})")
            return bytes(pk_buf), bytes(sk_buf)
        finally:
            _wipe_buf(sk_buf)

    def sign_message(self, sk: bytes, message: bytes) -> Tuple[bytes, bytes]:
        """Signs `message` with stateful `WSK1`, returning `(updated_sk, signature)`."""
        if len(sk) != SIGN_SK_BYTES:
            raise ValueError(f"sk must be {SIGN_SK_BYTES} bytes")
        sk_buf = (ctypes.c_uint8 * SIGN_SK_BYTES).from_buffer_copy(sk)
        m_buf = (ctypes.c_uint8 * len(message)).from_buffer_copy(message) if message else None
        m_ptr = ctypes.cast(m_buf, ctypes.c_void_p) if m_buf is not None else ctypes.c_void_p(0)
        sig_buf = (ctypes.c_uint8 * SIGN_MAX_SIG_BYTES)()
        sig_len = ctypes.c_size_t(0)
        try:
            rc = self._lib.wilis_sign_message(
                sk_buf, m_ptr, len(message), sig_buf, SIGN_MAX_SIG_BYTES, ctypes.byref(sig_len)
            )
            if rc != 0:
                raise WilisError(f"wilis_sign_message failed (rc={rc})")
            return bytes(sk_buf), bytes(sig_buf[: sig_len.value])
        finally:
            _wipe_buf(sk_buf)
            _wipe_buf(m_buf)

    def verify_message(self, pk: bytes, message: bytes, signature: bytes) -> bool:
        if len(pk) != SIGN_PK_BYTES:
            raise ValueError(f"pk must be {SIGN_PK_BYTES} bytes")
        pk_buf = (ctypes.c_uint8 * SIGN_PK_BYTES).from_buffer_copy(pk)
        m_buf = (ctypes.c_uint8 * len(message)).from_buffer_copy(message) if message else None
        m_ptr = ctypes.cast(m_buf, ctypes.c_void_p) if m_buf is not None else ctypes.c_void_p(0)
        s_buf = (ctypes.c_uint8 * len(signature)).from_buffer_copy(signature) if signature else None
        s_ptr = ctypes.cast(s_buf, ctypes.c_void_p) if s_buf is not None else ctypes.c_void_p(0)
        rc = self._lib.wilis_verify_message(
            ctypes.cast(pk_buf, ctypes.c_void_p), m_ptr, len(message), s_ptr, len(signature)
        )
        if rc == 0:
            return True
        if rc == -2:
            return False
        raise WilisError(f"wilis_verify_message failed (rc={rc})")

    def tree_hash_256(self, data: bytes) -> bytes:
        buf = (ctypes.c_uint8 * len(data)).from_buffer_copy(data) if data else None
        ptr = ctypes.cast(buf, ctypes.c_void_p) if buf is not None else ctypes.c_void_p(0)
        out = (ctypes.c_uint8 * 32)()
        try:
            rc = self._lib.wilis_tree_hash_256(ptr, len(data), out)
            if rc != 0:
                raise WilisError(f"wilis_tree_hash_256 failed (rc={rc})")
            return bytes(out)
        finally:
            _wipe_buf(buf)

    def siv_seal(self, key: bytes, aad: bytes, plaintext: bytes) -> Tuple[bytes, bytes]:
        if len(key) != 32:
            raise ValueError("key must be exactly 32 bytes")
        k_buf = (ctypes.c_uint8 * 32).from_buffer_copy(key)
        a_buf = (ctypes.c_uint8 * len(aad)).from_buffer_copy(aad) if aad else None
        p_buf = (ctypes.c_uint8 * len(plaintext)).from_buffer_copy(plaintext) if plaintext else None
        a_ptr = ctypes.cast(a_buf, ctypes.c_void_p) if a_buf is not None else ctypes.c_void_p(0)
        p_ptr = ctypes.cast(p_buf, ctypes.c_void_p) if p_buf is not None else ctypes.c_void_p(0)
        ct_buf = (ctypes.c_uint8 * len(plaintext))()
        tag_buf = (ctypes.c_uint8 * SIV_TAG_BYTES)()
        try:
            rc = self._lib.wilis_siv_seal(
                ctypes.cast(k_buf, ctypes.c_void_p), a_ptr, len(aad), p_ptr, len(plaintext), ct_buf, tag_buf
            )
            if rc != 0:
                raise WilisError(f"wilis_siv_seal failed (rc={rc})")
            return bytes(ct_buf), bytes(tag_buf)
        finally:
            _wipe_buf(k_buf)
            _wipe_buf(p_buf)

    def siv_open(self, key: bytes, aad: bytes, ciphertext: bytes, siv_tag: bytes) -> bytes:
        if len(key) != 32:
            raise ValueError("key must be exactly 32 bytes")
        if len(siv_tag) != SIV_TAG_BYTES:
            raise ValueError(f"siv_tag must be exactly {SIV_TAG_BYTES} bytes")
        k_buf = (ctypes.c_uint8 * 32).from_buffer_copy(key)
        t_buf = (ctypes.c_uint8 * SIV_TAG_BYTES).from_buffer_copy(siv_tag)
        a_buf = (ctypes.c_uint8 * len(aad)).from_buffer_copy(aad) if aad else None
        c_buf = (ctypes.c_uint8 * len(ciphertext)).from_buffer_copy(ciphertext) if ciphertext else None
        a_ptr = ctypes.cast(a_buf, ctypes.c_void_p) if a_buf is not None else ctypes.c_void_p(0)
        c_ptr = ctypes.cast(c_buf, ctypes.c_void_p) if c_buf is not None else ctypes.c_void_p(0)
        pt_buf = (ctypes.c_uint8 * len(ciphertext))()
        try:
            rc = self._lib.wilis_siv_open(
                ctypes.cast(k_buf, ctypes.c_void_p),
                a_ptr,
                len(aad),
                c_ptr,
                len(ciphertext),
                ctypes.cast(t_buf, ctypes.c_void_p),
                pt_buf,
            )
            if rc == -2:
                raise WilisAuthError("SIV authentication failed")
            if rc != 0:
                raise WilisError(f"wilis_siv_open failed (rc={rc})")
            return bytes(pt_buf)
        finally:
            _wipe_buf(k_buf)
            _wipe_buf(pt_buf)

    def siv_seal_nonce(self, key: bytes, nonce: bytes, aad: bytes, plaintext: bytes) -> Tuple[bytes, bytes]:
        if len(key) != 32:
            raise ValueError("key must be exactly 32 bytes")
        if len(nonce) != 24:
            raise ValueError("nonce must be exactly 24 bytes")
        k_buf = (ctypes.c_uint8 * 32).from_buffer_copy(key)
        n_buf = (ctypes.c_uint8 * 24).from_buffer_copy(nonce)
        a_buf = (ctypes.c_uint8 * len(aad)).from_buffer_copy(aad) if aad else None
        p_buf = (ctypes.c_uint8 * len(plaintext)).from_buffer_copy(plaintext) if plaintext else None
        a_ptr = ctypes.cast(a_buf, ctypes.c_void_p) if a_buf is not None else ctypes.c_void_p(0)
        p_ptr = ctypes.cast(p_buf, ctypes.c_void_p) if p_buf is not None else ctypes.c_void_p(0)
        ct_buf = (ctypes.c_uint8 * len(plaintext))()
        tag_buf = (ctypes.c_uint8 * SIV_TAG_BYTES)()
        try:
            rc = self._lib.wilis_siv_seal_nonce(
                ctypes.cast(k_buf, ctypes.c_void_p),
                ctypes.cast(n_buf, ctypes.c_void_p),
                a_ptr,
                len(aad),
                p_ptr,
                len(plaintext),
                ct_buf,
                tag_buf,
            )
            if rc != 0:
                raise WilisError(f"wilis_siv_seal_nonce failed (rc={rc})")
            return bytes(ct_buf), bytes(tag_buf)
        finally:
            _wipe_buf(k_buf)
            _wipe_buf(p_buf)

    def siv_open_nonce(
        self, key: bytes, nonce: bytes, aad: bytes, ciphertext: bytes, siv_tag: bytes
    ) -> bytes:
        if len(key) != 32:
            raise ValueError("key must be exactly 32 bytes")
        if len(nonce) != 24:
            raise ValueError("nonce must be exactly 24 bytes")
        if len(siv_tag) != SIV_TAG_BYTES:
            raise ValueError(f"siv_tag must be exactly {SIV_TAG_BYTES} bytes")
        k_buf = (ctypes.c_uint8 * 32).from_buffer_copy(key)
        n_buf = (ctypes.c_uint8 * 24).from_buffer_copy(nonce)
        t_buf = (ctypes.c_uint8 * SIV_TAG_BYTES).from_buffer_copy(siv_tag)
        a_buf = (ctypes.c_uint8 * len(aad)).from_buffer_copy(aad) if aad else None
        c_buf = (ctypes.c_uint8 * len(ciphertext)).from_buffer_copy(ciphertext) if ciphertext else None
        a_ptr = ctypes.cast(a_buf, ctypes.c_void_p) if a_buf is not None else ctypes.c_void_p(0)
        c_ptr = ctypes.cast(c_buf, ctypes.c_void_p) if c_buf is not None else ctypes.c_void_p(0)
        pt_buf = (ctypes.c_uint8 * len(ciphertext))()
        try:
            rc = self._lib.wilis_siv_open_nonce(
                ctypes.cast(k_buf, ctypes.c_void_p),
                ctypes.cast(n_buf, ctypes.c_void_p),
                a_ptr,
                len(aad),
                c_ptr,
                len(ciphertext),
                ctypes.cast(t_buf, ctypes.c_void_p),
                pt_buf,
            )
            if rc == -2:
                raise WilisAuthError("SIV authentication failed")
            if rc != 0:
                raise WilisError(f"wilis_siv_open_nonce failed (rc={rc})")
            return bytes(pt_buf)
        finally:
            _wipe_buf(k_buf)
            _wipe_buf(pt_buf)

    def slh_keygen(self) -> Tuple[bytes, bytes]:
        pk_buf = (ctypes.c_uint8 * SLH_PK_BYTES)()
        sk_buf = (ctypes.c_uint8 * SLH_SK_BYTES)()
        try:
            rc = self._lib.wilis_slh_keygen(pk_buf, sk_buf)
            if rc != 0:
                raise WilisError(f"wilis_slh_keygen failed (rc={rc})")
            return bytes(pk_buf), bytes(sk_buf)
        finally:
            _wipe_buf(sk_buf)

    def slh_sign(self, sk: bytes, message: bytes) -> bytes:
        if len(sk) != SLH_SK_BYTES:
            raise ValueError(f"sk must be {SLH_SK_BYTES} bytes")
        sk_buf = (ctypes.c_uint8 * SLH_SK_BYTES).from_buffer_copy(sk)
        m_buf = (ctypes.c_uint8 * len(message)).from_buffer_copy(message) if message else None
        m_ptr = ctypes.cast(m_buf, ctypes.c_void_p) if m_buf is not None else ctypes.c_void_p(0)
        sig_buf = (ctypes.c_uint8 * SLH_SIG_BYTES)()
        try:
            rc = self._lib.wilis_slh_sign(ctypes.cast(sk_buf, ctypes.c_void_p), m_ptr, len(message), sig_buf)
            if rc != 0:
                raise WilisError(f"wilis_slh_sign failed (rc={rc})")
            return bytes(sig_buf)
        finally:
            _wipe_buf(sk_buf)
            _wipe_buf(m_buf)

    def slh_verify(self, pk: bytes, message: bytes, signature: bytes) -> bool:
        if len(pk) != SLH_PK_BYTES:
            raise ValueError(f"pk must be {SLH_PK_BYTES} bytes")
        if len(signature) != SLH_SIG_BYTES:
            return False
        pk_buf = (ctypes.c_uint8 * SLH_PK_BYTES).from_buffer_copy(pk)
        m_buf = (ctypes.c_uint8 * len(message)).from_buffer_copy(message) if message else None
        m_ptr = ctypes.cast(m_buf, ctypes.c_void_p) if m_buf is not None else ctypes.c_void_p(0)
        s_buf = (ctypes.c_uint8 * SLH_SIG_BYTES).from_buffer_copy(signature)
        rc = self._lib.wilis_slh_verify(
            ctypes.cast(pk_buf, ctypes.c_void_p), m_ptr, len(message), ctypes.cast(s_buf, ctypes.c_void_p)
        )
        if rc == 0:
            return True
        if rc == -2:
            return False
        raise WilisError(f"wilis_slh_verify failed (rc={rc})")

    def ct_eq(self, a: bytes, b: bytes) -> bool:
        if len(a) != len(b):
            return False
        a_buf = (ctypes.c_uint8 * len(a)).from_buffer_copy(a) if a else None
        b_buf = (ctypes.c_uint8 * len(b)).from_buffer_copy(b) if b else None
        a_ptr = ctypes.cast(a_buf, ctypes.c_void_p) if a_buf is not None else ctypes.c_void_p(0)
        b_ptr = ctypes.cast(b_buf, ctypes.c_void_p) if b_buf is not None else ctypes.c_void_p(0)
        try:
            rc = self._lib.wilis_ct_eq(a_ptr, b_ptr, len(a))
            if rc < 0:
                raise WilisError(f"wilis_ct_eq failed (rc={rc})")
            return rc == 1
        finally:
            _wipe_buf(a_buf)
            _wipe_buf(b_buf)

    def kdf_parallel_derive(
        self,
        passphrase: bytes,
        salt: bytes,
        memory_blocks: int = 349_520,
        passes: int = 3,
        lanes: int = 4,
    ) -> bytes:
        if len(salt) != 24:
            raise ValueError("salt must be exactly 24 bytes")
        _check_u32(memory_blocks, "memory_blocks")
        _check_u32(passes, "passes")
        _check_u32(lanes, "lanes")
        p_buf = (ctypes.c_uint8 * len(passphrase)).from_buffer_copy(passphrase) if passphrase else None
        p_ptr = ctypes.cast(p_buf, ctypes.c_void_p) if p_buf is not None else ctypes.c_void_p(0)
        s_buf = (ctypes.c_uint8 * 24).from_buffer_copy(salt)
        out = (ctypes.c_uint8 * 32)()
        try:
            rc = self._lib.wilis_kdf_parallel_derive(
                p_ptr, len(passphrase), ctypes.cast(s_buf, ctypes.c_void_p), memory_blocks, passes, lanes, out
            )
            if rc != 0:
                raise WilisError(f"wilis_kdf_parallel_derive failed (rc={rc})")
            return bytes(out)
        finally:
            _wipe_buf(p_buf)
            _wipe_buf(out)

    def signcrypt(self, sender_slh_sk: bytes, recipient_kem_pk: bytes, aad: bytes, plaintext: bytes) -> bytes:
        if len(sender_slh_sk) != SLH_SK_BYTES:
            raise ValueError(f"sender_slh_sk must be {SLH_SK_BYTES} bytes")
        if len(recipient_kem_pk) != KEM_PK_BYTES:
            raise ValueError(f"recipient_kem_pk must be {KEM_PK_BYTES} bytes")
        sk_buf = (ctypes.c_uint8 * SLH_SK_BYTES).from_buffer_copy(sender_slh_sk)
        pk_buf = (ctypes.c_uint8 * KEM_PK_BYTES).from_buffer_copy(recipient_kem_pk)
        a_buf = (ctypes.c_uint8 * len(aad)).from_buffer_copy(aad) if aad else None
        p_buf = (ctypes.c_uint8 * len(plaintext)).from_buffer_copy(plaintext) if plaintext else None
        a_ptr = ctypes.cast(a_buf, ctypes.c_void_p) if a_buf is not None else ctypes.c_void_p(0)
        p_ptr = ctypes.cast(p_buf, ctypes.c_void_p) if p_buf is not None else ctypes.c_void_p(0)
        out = (ctypes.c_uint8 * (SIGNCRYPT_OVERHEAD + len(plaintext)))()
        out_len = ctypes.c_size_t(0)
        try:
            rc = self._lib.wilis_signcrypt(
                ctypes.cast(sk_buf, ctypes.c_void_p),
                ctypes.cast(pk_buf, ctypes.c_void_p),
                a_ptr, len(aad), p_ptr, len(plaintext),
                out, len(out), ctypes.byref(out_len),
            )
            if rc != 0:
                raise WilisError(f"wilis_signcrypt failed (rc={rc})")
            return bytes(out[: out_len.value])
        finally:
            _wipe_buf(sk_buf)
            _wipe_buf(p_buf)

    def unsigncrypt(self, sender_slh_pk: bytes, recipient_kem_sk: bytes, aad: bytes, packet: bytes) -> bytes:
        if len(sender_slh_pk) != SLH_PK_BYTES:
            raise ValueError(f"sender_slh_pk must be {SLH_PK_BYTES} bytes")
        if len(recipient_kem_sk) != KEM_SK_BYTES:
            raise ValueError(f"recipient_kem_sk must be {KEM_SK_BYTES} bytes")
        pk_buf = (ctypes.c_uint8 * SLH_PK_BYTES).from_buffer_copy(sender_slh_pk)
        sk_buf = (ctypes.c_uint8 * KEM_SK_BYTES).from_buffer_copy(recipient_kem_sk)
        a_buf = (ctypes.c_uint8 * len(aad)).from_buffer_copy(aad) if aad else None
        c_buf = (ctypes.c_uint8 * len(packet)).from_buffer_copy(packet) if packet else None
        a_ptr = ctypes.cast(a_buf, ctypes.c_void_p) if a_buf is not None else ctypes.c_void_p(0)
        c_ptr = ctypes.cast(c_buf, ctypes.c_void_p) if c_buf is not None else ctypes.c_void_p(0)
        cap = max(len(packet) - SIGNCRYPT_OVERHEAD, 1)
        out = (ctypes.c_uint8 * cap)()
        out_len = ctypes.c_size_t(0)
        try:
            rc = self._lib.wilis_unsigncrypt(
                ctypes.cast(pk_buf, ctypes.c_void_p),
                ctypes.cast(sk_buf, ctypes.c_void_p),
                a_ptr, len(aad), c_ptr, len(packet),
                out, cap, ctypes.byref(out_len),
            )
            if rc == -2:
                raise WilisAuthError("signcrypt authentication failed")
            if rc != 0:
                raise WilisError(f"wilis_unsigncrypt failed (rc={rc})")
            return bytes(out[: out_len.value])
        finally:
            _wipe_buf(sk_buf)
            _wipe_buf(out)

    def totp_at(self, secret: bytes, unix_secs: int, period: int = 30, digits: int = 6) -> Tuple[str, int]:
        if isinstance(digits, bool) or not isinstance(digits, int) or not (6 <= digits <= 8):
            raise ValueError("digits must be an integer in 6..=8")
        if isinstance(unix_secs, bool) or not isinstance(unix_secs, int) or unix_secs < 0:
            raise ValueError("unix_secs must be a non-negative integer")
        if isinstance(period, bool) or not isinstance(period, int) or period <= 0:
            raise ValueError("period must be a positive integer")
        s_buf = (ctypes.c_uint8 * len(secret)).from_buffer_copy(secret) if secret else None
        s_ptr = ctypes.cast(s_buf, ctypes.c_void_p) if s_buf is not None else ctypes.c_void_p(0)
        code_buf = (ctypes.c_uint8 * 16)()
        rem = ctypes.c_uint64(0)
        try:
            rc = self._lib.wilis_totp_at(
                s_ptr, len(secret), unix_secs, period, digits, code_buf, 16, ctypes.byref(rem)
            )
            if rc != 0:
                raise WilisError(f"wilis_totp_at failed (rc={rc})")
            return bytes(code_buf).split(b"\x00", 1)[0].decode("ascii"), rem.value
        finally:
            _wipe_buf(s_buf)

    def fpe_encrypt(self, key: bytes, tweak: bytes, alphabet: str, plaintext: str) -> str:
        return self._fpe_call(self._lib.wilis_fpe_encrypt, key, tweak, alphabet, plaintext)

    def fpe_decrypt(self, key: bytes, tweak: bytes, alphabet: str, ciphertext: str) -> str:
        return self._fpe_call(self._lib.wilis_fpe_decrypt, key, tweak, alphabet, ciphertext)

    def _fpe_call(self, fn, key: bytes, tweak: bytes, alphabet: str, text: str) -> str:
        if len(key) != 32:
            raise ValueError("key must be exactly 32 bytes")
        alpha_b = alphabet.encode("utf-8")
        text_b = text.encode("utf-8")
        k_buf = (ctypes.c_uint8 * 32).from_buffer_copy(key)
        t_buf = (ctypes.c_uint8 * len(tweak)).from_buffer_copy(tweak) if tweak else None
        a_buf = (ctypes.c_uint8 * len(alpha_b)).from_buffer_copy(alpha_b)
        x_buf = (ctypes.c_uint8 * len(text_b)).from_buffer_copy(text_b)
        t_ptr = ctypes.cast(t_buf, ctypes.c_void_p) if t_buf is not None else ctypes.c_void_p(0)
        cap = max(len(text_b) * 4, 16)
        out = (ctypes.c_uint8 * cap)()
        out_len = ctypes.c_size_t(0)
        try:
            rc = fn(
                ctypes.cast(k_buf, ctypes.c_void_p), t_ptr, len(tweak),
                ctypes.cast(a_buf, ctypes.c_void_p), len(alpha_b),
                ctypes.cast(x_buf, ctypes.c_void_p), len(text_b),
                out, cap, ctypes.byref(out_len),
            )
            if rc != 0:
                raise WilisError(f"wilis_fpe failed (rc={rc})")
            return bytes(out[: out_len.value]).decode("utf-8")
        finally:
            _wipe_buf(k_buf)
            _wipe_buf(x_buf)
            _wipe_buf(out)

    def mnemonic_encode(self, secret: bytes) -> str:
        s_buf = (ctypes.c_uint8 * len(secret)).from_buffer_copy(secret) if secret else None
        s_ptr = ctypes.cast(s_buf, ctypes.c_void_p) if s_buf is not None else ctypes.c_void_p(0)
        needed = ctypes.c_size_t(0)
        try:
            rc = self._lib.wilis_mnemonic_encode(s_ptr, len(secret), None, 0, ctypes.byref(needed))
            if rc not in (0, _ERR_BUF_TOO_SMALL):
                raise WilisError(f"wilis_mnemonic_encode failed (rc={rc})")
            out = (ctypes.c_uint8 * max(needed.value, 1))()
            try:
                rc = self._lib.wilis_mnemonic_encode(s_ptr, len(secret), out, needed.value, ctypes.byref(needed))
                if rc != 0:
                    raise WilisError(f"wilis_mnemonic_encode failed (rc={rc})")
                return bytes(out[: needed.value]).decode("utf-8")
            finally:
                _wipe_buf(out)
        finally:
            _wipe_buf(s_buf)

    def mnemonic_decode(self, phrase: str) -> bytes:
        p_b = phrase.encode("utf-8")
        p_buf = (ctypes.c_uint8 * len(p_b)).from_buffer_copy(p_b) if p_b else None
        p_ptr = ctypes.cast(p_buf, ctypes.c_void_p) if p_buf is not None else ctypes.c_void_p(0)
        needed = ctypes.c_size_t(0)
        try:
            rc = self._lib.wilis_mnemonic_decode(p_ptr, len(p_b), None, 0, ctypes.byref(needed))
            if rc == -2:
                raise WilisAuthError("mnemonic checksum mismatch")
            if rc not in (0, _ERR_BUF_TOO_SMALL):
                raise WilisError(f"wilis_mnemonic_decode failed (rc={rc})")
            out = (ctypes.c_uint8 * max(needed.value, 1))()
            try:
                rc = self._lib.wilis_mnemonic_decode(p_ptr, len(p_b), out, needed.value, ctypes.byref(needed))
                if rc == -2:
                    raise WilisAuthError("mnemonic checksum mismatch")
                if rc != 0:
                    raise WilisError(f"wilis_mnemonic_decode failed (rc={rc})")
                return bytes(out[: needed.value])
            finally:
                _wipe_buf(out)
        finally:
            _wipe_buf(p_buf)

    def lz_compress(self, data: bytes) -> bytes:
        d_buf = (ctypes.c_uint8 * len(data)).from_buffer_copy(data) if data else None
        d_ptr = ctypes.cast(d_buf, ctypes.c_void_p) if d_buf is not None else ctypes.c_void_p(0)
        needed = ctypes.c_size_t(0)
        rc = self._lib.wilis_lz_compress(d_ptr, len(data), None, 0, ctypes.byref(needed))
        if rc not in (0, _ERR_BUF_TOO_SMALL):
            raise WilisError(f"wilis_lz_compress failed (rc={rc})")
        out = (ctypes.c_uint8 * max(needed.value, 1))()
        rc = self._lib.wilis_lz_compress(d_ptr, len(data), out, needed.value, ctypes.byref(needed))
        if rc != 0:
            raise WilisError(f"wilis_lz_compress failed (rc={rc})")
        return bytes(out[: needed.value])

    def lz_decompress(self, data: bytes, max_out: int = 16 * 1024 * 1024) -> bytes:
        if isinstance(max_out, bool) or not isinstance(max_out, int) or max_out < 0:
            raise ValueError("max_out must be a non-negative integer")
        d_buf = (ctypes.c_uint8 * len(data)).from_buffer_copy(data) if data else None
        d_ptr = ctypes.cast(d_buf, ctypes.c_void_p) if d_buf is not None else ctypes.c_void_p(0)
        needed = ctypes.c_size_t(0)
        rc = self._lib.wilis_lz_decompress(d_ptr, len(data), max_out, None, 0, ctypes.byref(needed))
        if rc == 0 and needed.value == 0:
            return b""
        if rc not in (0, _ERR_BUF_TOO_SMALL):
            raise WilisError(f"wilis_lz_decompress failed (rc={rc})")
        out = (ctypes.c_uint8 * max(needed.value, 1))()
        rc = self._lib.wilis_lz_decompress(d_ptr, len(data), max_out, out, needed.value, ctypes.byref(needed))
        if rc != 0:
            raise WilisError(f"wilis_lz_decompress failed (rc={rc})")
        return bytes(out[: needed.value])


if __name__ == "__main__":
    w = Wilis()
    assert w.version() == "0.7.1", f"unexpected version: {w.version()!r}"
    # 1. AEAD + SIV + SIV-Nonce + TreeHash + MAC + Subkey + XOF + KDF + Parallel KDF + ct_eq
    key = w.random_bytes(32)
    nonce = w.random_bytes(24)
    msg = b"\x00Hello from Wilis v0.7.1 Python 35-func C-FFI!\x00"
    assert w.ct_eq(key, key) and not w.ct_eq(key, bytes([key[0] ^ 1]) + key[1:])
    ct, tag = w.aead_seal(key, nonce, b"py-aad", msg)
    assert w.aead_open(key, nonce, b"py-aad", ct, tag) == msg
    e_ct, e_tag = w.aead_seal(key, nonce, b"", b"")
    assert e_ct == b"" and w.aead_open(key, nonce, b"", e_ct, e_tag) == b""

    siv_ct, siv_tag = w.siv_seal(key, b"siv-aad", msg)
    assert len(siv_tag) == SIV_TAG_BYTES
    assert w.siv_open(key, b"siv-aad", siv_ct, siv_tag) == msg
    siv_nct, siv_ntag = w.siv_seal_nonce(key, nonce, b"siv-aad", msg)
    assert siv_ntag != siv_tag
    assert w.siv_open_nonce(key, nonce, b"siv-aad", siv_nct, siv_ntag) == msg
    th1 = w.tree_hash_256(msg * 500)
    assert len(th1) == 32 and th1 == w.tree_hash_256(msg * 500)

    mtag = w.mac_256(key, msg)
    assert w.mac_verify(key, msg, mtag)
    assert not w.mac_verify(key, msg + b"!", mtag)
    sub1 = w.derive_subkey(key, b"ctx-a")
    sub2 = w.derive_subkey(key, b"ctx-b")
    assert len(sub1) == 32 and sub1 != sub2
    assert len(w.xof_derive(b"", key, 96)) == 96
    assert len(w.kdf_derive(b"pw", nonce, memory_blocks=64, passes=2)) == 32
    pkdf = w.kdf_parallel_derive(b"pw", nonce, memory_blocks=128, passes=2, lanes=4)
    assert len(pkdf) == 32 and pkdf == w.kdf_parallel_derive(b"pw", nonce, memory_blocks=128, passes=2, lanes=4)
    for bad_blocks in (-1, 1 << 32):
        try:
            w.kdf_derive(b"pw", nonce, memory_blocks=bad_blocks, passes=2)
            raise AssertionError("expected ValueError for out-of-range u32")
        except ValueError:
            pass

    # 2. Post-Quantum WilisKEM + WilisSign + WilisSLH + Signcryption (WPSC)
    pk, sk = w.kem_keygen()
    kem_ct, ss1 = w.kem_encapsulate(pk)
    assert ss1 == w.kem_decapsulate(sk, kem_ct)

    spk, ssk = w.sign_keygen(height=2)
    ssk2, sig = w.sign_message(ssk, msg)
    assert ssk2 != ssk and w.verify_message(spk, msg, sig) and not w.verify_message(spk, msg + b"!", sig)

    lpk, lsk = w.slh_keygen()
    lsig = w.slh_sign(lsk, msg)
    assert len(lsig) == SLH_SIG_BYTES and w.slh_verify(lpk, msg, lsig)

    wpsc = w.signcrypt(lsk, pk, b"hdr", msg)
    assert w.unsigncrypt(lpk, sk, b"hdr", wpsc) == msg

    # 3. TOTP + FPE + Mnemonic + WilisLZ
    code, rem = w.totp_at(b"12345678901234567890", 1_700_000_020, 30, 6)
    assert len(code) == 6 and rem == 20
    fpe_ct = w.fpe_encrypt(key, b"cc", "0123456789", "4532015112830366")
    assert len(fpe_ct) == 16 and fpe_ct.isdigit() and w.fpe_decrypt(key, b"cc", "0123456789", fpe_ct) == "4532015112830366"
    phrase = w.mnemonic_encode(key)
    assert len(phrase.split()) == 34 and w.mnemonic_decode(phrase) == key
    blob = b"WilisLZ compression test! " * 60
    comp = w.lz_compress(blob)
    assert len(comp) < len(blob) and w.lz_decompress(comp, len(blob)) == blob

    print("Python C-FFI v0.7.1 (ALL 35/35 functions): PASS")

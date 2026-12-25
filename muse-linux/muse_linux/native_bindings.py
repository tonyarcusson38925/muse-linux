"""ctypes bindings for libmuse_noise.so and libmuse_opus.so."""

from __future__ import annotations

import ctypes
from pathlib import Path

_NATIVE_DIR = Path(__file__).resolve().parents[1] / "native"

PQ_SUITE_MLKEM768_P521 = 1
PQ_SUITE_MLKEM1024_P521 = 2


def _load_lib(name: str) -> ctypes.CDLL:
    path = _NATIVE_DIR / name
    if not path.is_file():
        raise FileNotFoundError(f"Native library not built: {path}. Run `make -C {_NATIVE_DIR}`.")
    return ctypes.CDLL(str(path))


class MuseOpusEncoder:
    """Wrapper matching the decompiled muse_opus.dll ABI."""

    def __init__(self, sample_rate: int = 24000, bitrate: int = 24000) -> None:
        self._lib = _load_lib("libmuse_opus.so")
        self._lib.muse_opus_abi_version.restype = ctypes.c_uint32
        self._lib.muse_opus_create.argtypes = [ctypes.c_int32, ctypes.c_int32, ctypes.POINTER(ctypes.c_uint32)]
        self._lib.muse_opus_create.restype = ctypes.c_void_p
        self._lib.muse_opus_encode.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_int16),
            ctypes.c_int32,
            ctypes.c_char_p,
            ctypes.c_int32,
        ]
        self._lib.muse_opus_encode.restype = ctypes.c_int32
        self._lib.muse_opus_destroy.argtypes = [ctypes.c_void_p]
        self._lib.muse_opus_destroy.restype = None

        lookahead = ctypes.c_uint32(0)
        self._handle = self._lib.muse_opus_create(sample_rate, bitrate, ctypes.byref(lookahead))
        if not self._handle:
            raise RuntimeError(f"muse_opus_create({sample_rate}, {bitrate}) failed")
        self.sample_rate = sample_rate
        self.bitrate = bitrate
        self.lookahead_48k = lookahead.value

    @property
    def abi_version(self) -> int:
        return int(self._lib.muse_opus_abi_version())

    def encode(self, pcm_s16le: bytes, frame_size: int, max_bytes: int = 4000) -> bytes:
        if not self._handle:
            raise RuntimeError("MuseOpusEncoder is closed")
        expected_bytes = frame_size * 2
        if len(pcm_s16le) != expected_bytes:
            raise ValueError(f"Expected {expected_bytes} PCM bytes for {frame_size} mono samples, got {len(pcm_s16le)}")
        pcm_arr = (ctypes.c_int16 * frame_size).from_buffer_copy(pcm_s16le)
        out = ctypes.create_string_buffer(max_bytes)
        n = self._lib.muse_opus_encode(self._handle, pcm_arr, frame_size, out, max_bytes)
        if n < 0:
            raise RuntimeError("muse_opus_encode failed")
        return out.raw[:n]

    def close(self) -> None:
        if getattr(self, "_handle", None):
            self._lib.muse_opus_destroy(self._handle)
            self._handle = None

    def __enter__(self) -> "MuseOpusEncoder":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def __del__(self) -> None:
        self.close()


class NoiseXXSession:
    """Wrapper for libmuse_noise.so implementing Noise_XX_25519_AESGCM_SHA256."""

    def __init__(self, initiator: bool = True) -> None:
        self._lib = _load_lib("libmuse_noise.so")
        self._lib.muse_noise_abi_version.restype = ctypes.c_uint32
        self._lib.muse_noise_new.argtypes = [ctypes.c_int]
        self._lib.muse_noise_new.restype = ctypes.c_void_p
        self._lib.muse_noise_free.argtypes = [ctypes.c_void_p]
        self._lib.muse_noise_free.restype = None

        buf_sig = [
            ctypes.c_void_p,
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.POINTER(ctypes.c_size_t),
        ]
        for fn in (
            "muse_noise_write_msg1",
            "muse_noise_read_msg1",
            "muse_noise_write_msg2",
            "muse_noise_read_msg2",
            "muse_noise_write_msg3",
            "muse_noise_read_msg3",
            "muse_noise_encrypt",
            "muse_noise_decrypt",
        ):
            sym = getattr(self._lib, fn)
            sym.argtypes = buf_sig
            sym.restype = ctypes.c_int

        self._lib.muse_noise_handshake_hash.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
        self._lib.muse_noise_handshake_hash.restype = ctypes.c_int
        self._lib.muse_noise_remote_static.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
        self._lib.muse_noise_remote_static.restype = ctypes.c_int

        self._handle = self._lib.muse_noise_new(1 if initiator else 0)
        if not self._handle:
            raise RuntimeError("muse_noise_new failed")

    def _call(self, fn_name: str, data: bytes, extra_cap: int = 128) -> bytes:
        if not self._handle:
            raise RuntimeError("NoiseXXSession is closed")
        cap = max(len(data) + extra_cap, 256)
        out = ctypes.create_string_buffer(cap)
        out_len = ctypes.c_size_t(0)
        rc = getattr(self._lib, fn_name)(self._handle, data, len(data), out, cap, ctypes.byref(out_len))
        if rc != 0:
            raise RuntimeError(f"{fn_name} failed (rc={rc})")
        return out.raw[: out_len.value]

    def write_msg1(self, payload: bytes = b"") -> bytes:
        return self._call("muse_noise_write_msg1", payload)

    def read_msg1(self, msg: bytes) -> bytes:
        return self._call("muse_noise_read_msg1", msg)

    def write_msg2(self, payload: bytes = b"") -> bytes:
        return self._call("muse_noise_write_msg2", payload)

    def read_msg2(self, msg: bytes) -> bytes:
        return self._call("muse_noise_read_msg2", msg)

    def write_msg3(self, payload: bytes = b"") -> bytes:
        return self._call("muse_noise_write_msg3", payload)

    def read_msg3(self, msg: bytes) -> bytes:
        return self._call("muse_noise_read_msg3", msg)

    def encrypt(self, plaintext: bytes) -> bytes:
        return self._call("muse_noise_encrypt", plaintext, extra_cap=16)

    def decrypt(self, ciphertext: bytes) -> bytes:
        return self._call("muse_noise_decrypt", ciphertext, extra_cap=0)

    def handshake_hash(self) -> bytes:
        out = ctypes.create_string_buffer(32)
        if self._lib.muse_noise_handshake_hash(self._handle, out) != 0:
            raise RuntimeError("muse_noise_handshake_hash failed")
        return out.raw

    def remote_static(self) -> bytes:
        out = ctypes.create_string_buffer(32)
        if self._lib.muse_noise_remote_static(self._handle, out) != 0:
            raise RuntimeError("muse_noise_remote_static failed")
        return out.raw

    def close(self) -> None:
        if getattr(self, "_handle", None):
            self._lib.muse_noise_free(self._handle)
            self._handle = None

    def __enter__(self) -> "NoiseXXSession":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def __del__(self) -> None:
        self.close()


class PQNoiseSession:
    """Wrapper for libmuse_noise.so implementing Noise_NX1mlkem_MLKEM{768,1024}+P521_AESGCM_SHA512."""

    def __init__(self, suite: int = PQ_SUITE_MLKEM768_P521, initiator: bool = True) -> None:
        if suite not in (PQ_SUITE_MLKEM768_P521, PQ_SUITE_MLKEM1024_P521):
            raise ValueError(f"Unsupported PQ Noise suite: {suite}")
        self._lib = _load_lib("libmuse_noise.so")
        self._lib.muse_pq_noise_new.argtypes = [ctypes.c_int, ctypes.c_int]
        self._lib.muse_pq_noise_new.restype = ctypes.c_void_p
        self._lib.muse_pq_noise_free.argtypes = [ctypes.c_void_p]
        self._lib.muse_pq_noise_free.restype = None

        buf_sig = [
            ctypes.c_void_p,
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.POINTER(ctypes.c_size_t),
        ]
        for fn in (
            "muse_pq_noise_write_msg1",
            "muse_pq_noise_read_msg1",
            "muse_pq_noise_write_msg2",
            "muse_pq_noise_read_msg2",
            "muse_pq_noise_encrypt",
            "muse_pq_noise_decrypt",
        ):
            sym = getattr(self._lib, fn)
            sym.argtypes = buf_sig
            sym.restype = ctypes.c_int

        self._lib.muse_pq_noise_handshake_hash.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
        self._lib.muse_pq_noise_handshake_hash.restype = ctypes.c_int
        self._lib.muse_pq_noise_remote_static.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
        self._lib.muse_pq_noise_remote_static.restype = ctypes.c_int

        self.suite = suite
        self._handle = self._lib.muse_pq_noise_new(suite, 1 if initiator else 0)
        if not self._handle:
            raise RuntimeError(f"muse_pq_noise_new({suite}) failed")

    def _call(self, fn_name: str, data: bytes, extra_cap: int = 4096) -> bytes:
        if not self._handle:
            raise RuntimeError("PQNoiseSession is closed")
        cap = max(len(data) + extra_cap, 4096)
        out = ctypes.create_string_buffer(cap)
        out_len = ctypes.c_size_t(0)
        rc = getattr(self._lib, fn_name)(self._handle, data, len(data), out, cap, ctypes.byref(out_len))
        if rc != 0:
            raise RuntimeError(f"{fn_name} failed (rc={rc})")
        return out.raw[: out_len.value]

    def write_msg1(self, payload: bytes = b"") -> bytes:
        return self._call("muse_pq_noise_write_msg1", payload)

    def read_msg1(self, msg: bytes) -> bytes:
        return self._call("muse_pq_noise_read_msg1", msg)

    def write_msg2(self, payload: bytes = b"") -> bytes:
        return self._call("muse_pq_noise_write_msg2", payload)

    def read_msg2(self, msg: bytes) -> bytes:
        return self._call("muse_pq_noise_read_msg2", msg)

    def encrypt(self, plaintext: bytes) -> bytes:
        return self._call("muse_pq_noise_encrypt", plaintext, extra_cap=16)

    def decrypt(self, ciphertext: bytes) -> bytes:
        return self._call("muse_pq_noise_decrypt", ciphertext, extra_cap=0)

    def handshake_hash(self) -> bytes:
        out = ctypes.create_string_buffer(64)
        if self._lib.muse_pq_noise_handshake_hash(self._handle, out) != 0:
            raise RuntimeError("muse_pq_noise_handshake_hash failed")
        return out.raw

    def remote_static(self) -> bytes:
        out = ctypes.create_string_buffer(133)
        if self._lib.muse_pq_noise_remote_static(self._handle, out) != 0:
            raise RuntimeError("muse_pq_noise_remote_static failed")
        return out.raw

    def close(self) -> None:
        if getattr(self, "_handle", None):
            self._lib.muse_pq_noise_free(self._handle)
            self._handle = None

    def __enter__(self) -> "PQNoiseSession":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def __del__(self) -> None:
        self.close()

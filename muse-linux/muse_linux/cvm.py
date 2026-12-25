"""Confidential VM (CVM) AMD SEV-SNP attestation parser/verifier and key derivation."""

from __future__ import annotations

import hashlib
import hmac
import struct
from dataclasses import dataclass
from typing import Iterable

from .noise import _iter_fields

SEV_SNP_REPORT_SIZE = 1184
CVM_LUKS_INFO_PREFIX = b"hatch:rv-luks:v1:"


@dataclass(frozen=True)
class SevSnpReport:
    version: int
    guest_svn: int
    policy: int
    family_id: bytes
    image_id: bytes
    vmpl: int
    signature_algo: int
    current_tcb: int
    platform_info: int
    report_data: bytes      # 64 bytes
    measurement: bytes      # 48 bytes
    host_data: bytes        # 32 bytes
    id_key_digest: bytes    # 48 bytes
    author_key_digest: bytes  # 48 bytes
    report_id: bytes        # 32 bytes
    chip_id: bytes          # 64 bytes
    signature: bytes        # 512 bytes

    @classmethod
    def parse(cls, raw: bytes) -> "SevSnpReport":
        if len(raw) < SEV_SNP_REPORT_SIZE:
            raise ValueError(f"AMD SEV-SNP report too short ({len(raw)} < {SEV_SNP_REPORT_SIZE})")
        version, guest_svn, policy = struct.unpack_from("<IIQ", raw, 0x00)
        family_id = raw[0x10:0x20]
        image_id = raw[0x20:0x30]
        vmpl, signature_algo, current_tcb, platform_info = struct.unpack_from("<IIQQ", raw, 0x30)
        report_data = raw[0x50:0x90]
        measurement = raw[0x90:0xC0]
        host_data = raw[0xC0:0xE0]
        id_key_digest = raw[0xE0:0x110]
        author_key_digest = raw[0x110:0x140]
        report_id = raw[0x140:0x160]
        chip_id = raw[0x1A0:0x1E0]
        signature = raw[0x2A0:0x4A0]
        return cls(
            version=version,
            guest_svn=guest_svn,
            policy=policy,
            family_id=family_id,
            image_id=image_id,
            vmpl=vmpl,
            signature_algo=signature_algo,
            current_tcb=current_tcb,
            platform_info=platform_info,
            report_data=report_data,
            measurement=measurement,
            host_data=host_data,
            id_key_digest=id_key_digest,
            author_key_digest=author_key_digest,
            report_id=report_id,
            chip_id=chip_id,
            signature=signature,
        )


@dataclass(frozen=True)
class CvmChallenge:
    attestation: bytes = b""
    state: int = 0
    chip_binding: bytes | None = None
    extra: bytes | None = None


def parse_cvm_challenge(payload: bytes) -> CvmChallenge:
    """Parses the Noise msg2 CVM challenge protobuf (field 1 attestation, 2 state, 3 chipBinding, 4 extra)."""
    attestation = b""
    state = 0
    chip_binding: bytes | None = None
    extra: bytes | None = None
    for fno, wire, val in _iter_fields(payload):
        if fno == 1 and wire == 2:
            attestation = val
        elif fno == 2 and wire == 0:
            state = val
        elif fno == 3 and wire == 2:
            chip_binding = val
        elif fno == 4 and wire == 2:
            extra = val
    return CvmChallenge(attestation=attestation, state=state, chip_binding=chip_binding, extra=extra)


def compute_expected_report_data(
    handshake_hash: bytes,
    server_static: bytes,
    client_nonce: bytes = b"",
) -> bytes:
    """Computes the 64-byte SHA-512 binding expected in SEV-SNP report_data."""
    h = hashlib.sha512()
    h.update(handshake_hash)
    h.update(server_static)
    if client_nonce:
        h.update(client_nonce)
    return h.digest()


def verify_sev_snp_report(
    report: SevSnpReport,
    *,
    expected_report_data: bytes | None = None,
    allowed_measurements: Iterable[bytes] | None = None,
    expected_host_data: bytes | None = None,
    allowed_chip_ids: Iterable[bytes] | None = None,
) -> tuple[bool, str]:
    if report.version < 2:
        return False, "unsupported_report_version"
    if expected_report_data is not None:
        if len(expected_report_data) == 32:
            if not hmac.compare_digest(report.report_data[:32], expected_report_data):
                return False, "report_data_mismatch"
        elif len(expected_report_data) == 64:
            if not hmac.compare_digest(report.report_data, expected_report_data):
                return False, "report_data_mismatch"
        else:
            return False, "invalid_expected_report_data_length"
    if allowed_measurements is not None:
        allowed_m = list(allowed_measurements)
        if allowed_m and not any(hmac.compare_digest(report.measurement, m) for m in allowed_m):
            return False, "measurement_rejected"
    if expected_host_data is not None:
        if not hmac.compare_digest(report.host_data, expected_host_data):
            return False, "host_data_mismatch"
    if allowed_chip_ids is not None:
        allowed_c = list(allowed_chip_ids)
        if allowed_c and not any(hmac.compare_digest(report.chip_id, c) for c in allowed_c):
            return False, "chip_rejected"
    return True, "accepted"


def hkdf_sha256(ikm: bytes, *, salt: bytes = b"", info: bytes = b"", length: int = 32) -> bytes:
    if not salt:
        salt = b"\x00" * 32
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    out = bytearray()
    prev = b""
    counter = 1
    while len(out) < length:
        prev = hmac.new(prk, prev + info + bytes([counter]), hashlib.sha256).digest()
        out.extend(prev)
        counter += 1
    return bytes(out[:length])


def derive_cvm_luks_key(recovery_secret: bytes, env_id: str, *, salt: bytes = b"") -> bytes:
    """Derives a 32-byte CVM key using HKDF-SHA256 with `hatch:rv-luks:v1:<env_id>`."""
    info = CVM_LUKS_INFO_PREFIX + env_id.encode("utf-8")
    return hkdf_sha256(recovery_secret, salt=salt, info=info, length=32)

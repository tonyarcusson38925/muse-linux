import struct
import unittest

from muse_linux.cvm import (
    SEV_SNP_REPORT_SIZE,
    SevSnpReport,
    compute_expected_report_data,
    derive_cvm_luks_key,
    parse_cvm_challenge,
    verify_sev_snp_report,
)
from muse_linux.noise import _field_bytes, _field_varint


class TestCvm(unittest.TestCase):
    def _make_report(self, *, report_data: bytes, measurement: bytes, host_data: bytes, chip_id: bytes) -> bytes:
        buf = bytearray(SEV_SNP_REPORT_SIZE)
        struct.pack_into("<IIQ", buf, 0x00, 2, 1, 0x30000)
        struct.pack_into("<IIQQ", buf, 0x30, 0, 1, 0x1234, 0x5678)
        buf[0x50:0x90] = report_data
        buf[0x90:0xC0] = measurement
        buf[0xC0:0xE0] = host_data
        buf[0x1A0:0x1E0] = chip_id
        return bytes(buf)

    def test_sev_snp_parse_and_verify(self):
        hh = b"\x01" * 64
        rs = b"\x02" * 133
        nonce = b"\x03" * 32
        rd = compute_expected_report_data(hh, rs, nonce)
        meas = b"\xaa" * 48
        hd = b"\xbb" * 32
        chip = b"\xcc" * 64

        raw = self._make_report(report_data=rd, measurement=meas, host_data=hd, chip_id=chip)
        report = SevSnpReport.parse(raw)
        self.assertEqual(report.version, 2)
        self.assertEqual(report.measurement, meas)
        self.assertEqual(report.chip_id, chip)

        ok, reason = verify_sev_snp_report(
            report,
            expected_report_data=rd,
            allowed_measurements=[meas],
            expected_host_data=hd,
            allowed_chip_ids=[chip],
        )
        self.assertTrue(ok)
        self.assertEqual(reason, "accepted")

        ok_bad, reason_bad = verify_sev_snp_report(report, allowed_measurements=[b"\xff" * 48])
        self.assertFalse(ok_bad)
        self.assertEqual(reason_bad, "measurement_rejected")

    def test_parse_cvm_challenge_and_hkdf(self):
        pb = _field_bytes(1, b"attest-bytes") + _field_varint(2, 3) + _field_bytes(3, b"chip-bind")
        ch = parse_cvm_challenge(pb)
        self.assertEqual(ch.attestation, b"attest-bytes")
        self.assertEqual(ch.state, 3)
        self.assertEqual(ch.chip_binding, b"chip-bind")

        k1 = derive_cvm_luks_key(b"secret", "env-1")
        k2 = derive_cvm_luks_key(b"secret", "env-2")
        self.assertEqual(len(k1), 32)
        self.assertNotEqual(k1, k2)


if __name__ == "__main__":
    unittest.main()

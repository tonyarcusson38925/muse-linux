import math
import struct
import unittest

from muse_linux.native_bindings import (
    MuseOpusEncoder,
    NoiseXXSession,
    PQNoiseSession,
    PQ_SUITE_MLKEM768_P521,
    PQ_SUITE_MLKEM1024_P521,
)
from muse_linux.noise import (
    NoiseFrameAssembler,
    ServiceType,
    build_noise_ws_url,
    decode_service_response,
    encode_service_http_request,
    encode_transport_frames,
    MAX_CHUNK_PAYLOAD,
)


class TestNativeLibs(unittest.TestCase):
    def test_opus_abi_and_encode(self):
        with MuseOpusEncoder(sample_rate=24000, bitrate=24000) as enc:
            self.assertEqual(enc.abi_version, 1)
            self.assertGreater(enc.lookahead_48k, 0)
            frame_size = 480  # 20ms at 24kHz
            samples = [int(8000 * math.sin(2 * math.pi * 440 * i / 24000)) for i in range(frame_size)]
            pcm = struct.pack(f"<{frame_size}h", *samples)
            encoded = enc.encode(pcm, frame_size)
            self.assertGreater(len(encoded), 0)
            self.assertLess(len(encoded), len(pcm))

    def test_noise_xx_handshake_and_transport_roundtrip(self):
        with NoiseXXSession(initiator=True) as client, NoiseXXSession(initiator=False) as server:
            msg1 = client.write_msg1(b"\x10\x01")
            p1 = server.read_msg1(msg1)
            self.assertEqual(p1, b"\x10\x01")

            msg2 = server.write_msg2(b"server-attest")
            p2 = client.read_msg2(msg2)
            self.assertEqual(p2, b"server-attest")

            msg3 = client.write_msg3(b"client-ok")
            p3 = server.read_msg3(msg3)
            self.assertEqual(p3, b"client-ok")

            self.assertEqual(client.handshake_hash(), server.handshake_hash())
            self.assertEqual(len(client.remote_static()), 32)
            self.assertEqual(len(server.remote_static()), 32)

            # Client -> Server transport roundtrip
            ct1 = client.encrypt(b"hello over noise")
            self.assertEqual(server.decrypt(ct1), b"hello over noise")

            # Server -> Client transport roundtrip
            ct2 = server.encrypt(b"reply over noise")
            self.assertEqual(client.decrypt(ct2), b"reply over noise")

            # Tampered ciphertext must fail
            bad = bytearray(ct2)
            bad[-1] ^= 0xFF
            with self.assertRaises(RuntimeError):
                client.decrypt(bytes(bad))

    def _run_pq_roundtrip(self, suite: int):
        with PQNoiseSession(suite=suite, initiator=True) as client, PQNoiseSession(suite=suite, initiator=False) as server:
            msg1 = client.write_msg1(b"\x0a\x20" + b"\x11" * 32)
            p1 = server.read_msg1(msg1)
            self.assertEqual(p1, b"\x0a\x20" + b"\x11" * 32)

            msg2 = server.write_msg2(b"sev-snp-cvm-attestation")
            p2 = client.read_msg2(msg2)
            self.assertEqual(p2, b"sev-snp-cvm-attestation")

            self.assertEqual(len(client.handshake_hash()), 64)
            self.assertEqual(client.handshake_hash(), server.handshake_hash())
            self.assertEqual(len(client.remote_static()), 133)

            ct1 = client.encrypt(b"post-quantum hello")
            self.assertEqual(server.decrypt(ct1), b"post-quantum hello")

            ct2 = server.encrypt(b"post-quantum reply")
            self.assertEqual(client.decrypt(ct2), b"post-quantum reply")

            bad = bytearray(ct2)
            bad[0] ^= 0xAA
            with self.assertRaises(RuntimeError):
                client.decrypt(bytes(bad))

    def test_pq_noise_mlkem768_p521_roundtrip(self):
        self._run_pq_roundtrip(PQ_SUITE_MLKEM768_P521)

    def test_pq_noise_mlkem1024_p521_roundtrip(self):
        self._run_pq_roundtrip(PQ_SUITE_MLKEM1024_P521)

    def test_noise_transport_framing_chunked(self):
        big = b"A" * (MAX_CHUNK_PAYLOAD * 2 + 123)
        frames = encode_transport_frames(big, chunk_id=42)
        self.assertEqual(len(frames), 3)
        asm = NoiseFrameAssembler()
        self.assertIsNone(asm.feed(frames[0]))
        self.assertIsNone(asm.feed(frames[2]))  # out-of-order reassembly
        out = asm.feed(frames[1])
        self.assertEqual(out, big)

    def test_noise_ws_url_builder(self):
        url = build_noise_ws_url(
            "https://vm1.metaaivm.com/ws",
            "tok123",
            vm_name="vm1",
            notary_token="notary",
            request_id="req-1",
        )
        self.assertTrue(url.startswith("wss://vm1.metaaivm.com/v1/noise?"))
        self.assertIn("vm_id=vm1", url)
        self.assertIn("auth_token=tok123", url)
        self.assertIn("notary_token=notary", url)
        self.assertIn("request_id=req-1", url)

    def test_service_http_request_encode_and_response_decode(self):
        req_bytes = encode_service_http_request(
            7, ServiceType.DAEMON, "GET", "/api/ping", headers=[("Accept", "application/json")]
        )
        self.assertGreater(len(req_bytes), 10)

        # Build a synthetic ServiceResponse { 1: ServiceFrame { 1: 7, 3: ApplicationResponse { 1: 200, 3: "pong", 4: 1 } } }
        from muse_linux.noise import _field_bytes, _field_varint

        app_resp = _field_varint(1, 200) + _field_bytes(3, b"pong") + _field_varint(4, 1)
        svc_frame = _field_varint(1, 7) + _field_bytes(3, app_resp)
        svc_resp = _field_bytes(1, svc_frame)
        kind, sid, resp = decode_service_response(svc_resp)
        self.assertEqual(kind, "response")
        self.assertEqual(sid, 7)
        self.assertEqual(resp.status, 200)
        self.assertEqual(resp.body, b"pong")
        self.assertTrue(resp.end_body)


if __name__ == "__main__":
    unittest.main()

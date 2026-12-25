import math
import struct
import unittest

from muse_linux.dictation import (
    DICTATION_BITRATE,
    DICTATION_FRAME_SAMPLES,
    DICTATION_SAMPLE_RATE,
    OggOpusMuxer,
    _ogg_crc32,
    compute_rms_level,
    parse_asr_ndjson_line,
)
from muse_linux.native_bindings import MuseOpusEncoder


class TestDictation(unittest.TestCase):
    def test_ogg_opus_muxer_with_real_encoder_and_crc(self):
        with MuseOpusEncoder(DICTATION_SAMPLE_RATE, DICTATION_BITRATE) as enc:
            muxer = OggOpusMuxer(DICTATION_SAMPLE_RATE, 1, pre_skip_48k=enc.lookahead_48k, serial=0x12345678)
            h1, h2 = muxer.header_pages()
            self.assertTrue(h1.startswith(b"OggS"))
            self.assertIn(b"OpusHead", h1)
            self.assertIn(b"OpusTags", h2)

            # Verify CRC-32 matchesRFC 3533
            stored_crc = struct.unpack_from("<I", h1, 22)[0]
            zeroed = bytearray(h1)
            struct.pack_into("<I", zeroed, 22, 0)
            self.assertEqual(stored_crc, _ogg_crc32(bytes(zeroed)))

            samples = [int(6000 * math.sin(2 * math.pi * 440 * i / DICTATION_SAMPLE_RATE)) for i in range(DICTATION_FRAME_SAMPLES)]
            pcm = struct.pack(f"<{DICTATION_FRAME_SAMPLES}h", *samples)
            self.assertGreater(compute_rms_level(pcm), 0.1)
            pkt = enc.encode(pcm, DICTATION_FRAME_SAMPLES)
            p = muxer.packet_page(pkt, samples_48k=960, eos=True)
            self.assertTrue(p.startswith(b"OggS"))
            self.assertEqual(p[5], 0x04)

    def test_parse_asr_ndjson_lines(self):
        self.assertEqual(parse_asr_ndjson_line('{"ack": true}'), {"type": "ack"})
        tr = parse_asr_ndjson_line('{"transcript": "hello world", "is_final": true}')
        self.assertEqual(tr, {"type": "transcript", "text": "hello world", "isFinal": True})
        self.assertIsNone(parse_asr_ndjson_line("   "))


if __name__ == "__main__":
    unittest.main()

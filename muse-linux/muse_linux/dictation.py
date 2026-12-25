"""Audio dictation pipeline: PipeWire/Pulse capture -> libmuse_opus.so -> RFC 7845 Ogg/Opus muxer."""

from __future__ import annotations

import json
import math
import os
import shutil
import struct
import subprocess
import threading
from typing import Callable

from .native_bindings import MuseOpusEncoder

DICTATION_SAMPLE_RATE = 24000
DICTATION_BITRATE = 24000
DICTATION_FRAME_SAMPLES = 480  # 20ms at 24kHz
DICTATION_FRAME_BYTES = DICTATION_FRAME_SAMPLES * 2
DICTATION_ENDPOINT = "/api/voice/dictation?sample_rate_hz=24000"


def _ogg_crc32(data: bytes) -> int:
    """RFC 3533 Ogg CRC-32 (polynomial 0x04c11db7, non-reflected, init 0, xor 0)."""
    crc = 0
    for b in data:
        crc ^= b << 24
        for _ in range(8):
            if crc & 0x80000000:
                crc = ((crc << 1) ^ 0x04C11DB7) & 0xFFFFFFFF
            else:
                crc = (crc << 1) & 0xFFFFFFFF
    return crc


def build_ogg_page(
    packet: bytes,
    *,
    serial: int,
    sequence: int,
    granule_pos: int,
    header_type: int = 0,
) -> bytes:
    lacing = bytearray()
    rem = len(packet)
    while rem >= 255:
        lacing.append(255)
        rem -= 255
    lacing.append(rem)

    header = struct.pack(
        "<4sBBQIIIB",
        b"OggS",
        0,
        header_type,
        granule_pos & 0xFFFFFFFFFFFFFFFF,
        serial & 0xFFFFFFFF,
        sequence & 0xFFFFFFFF,
        0,  # CRC placeholder
        len(lacing),
    )
    page = bytearray(header + bytes(lacing) + packet)
    crc = _ogg_crc32(bytes(page))
    struct.pack_into("<I", page, 22, crc)
    return bytes(page)


class OggOpusMuxer:
    """Minimal RFC 7845 Ogg/Opus stream builder."""

    def __init__(
        self,
        sample_rate: int = DICTATION_SAMPLE_RATE,
        channels: int = 1,
        pre_skip_48k: int = 312,
        serial: int | None = None,
    ) -> None:
        self.sample_rate = sample_rate
        self.channels = channels
        self.pre_skip_48k = pre_skip_48k
        self.serial = serial if serial is not None else int.from_bytes(os.urandom(4), "little")
        self._seq = 0
        self._granule = 0

    def header_pages(self) -> list[bytes]:
        opus_head = struct.pack(
            "<8sBBHIhB",
            b"OpusHead",
            1,
            self.channels,
            self.pre_skip_48k & 0xFFFF,
            self.sample_rate,
            0,  # output gain
            0,  # mapping family 0
        )
        p1 = build_ogg_page(
            opus_head,
            serial=self.serial,
            sequence=self._seq,
            granule_pos=0,
            header_type=0x02,  # BOS
        )
        self._seq += 1

        vendor = b"muse-linux"
        opus_tags = b"OpusTags" + struct.pack("<I", len(vendor)) + vendor + struct.pack("<I", 0)
        p2 = build_ogg_page(
            opus_tags,
            serial=self.serial,
            sequence=self._seq,
            granule_pos=0,
            header_type=0x00,
        )
        self._seq += 1
        return [p1, p2]

    def packet_page(self, opus_packet: bytes, samples_48k: int = 960, *, eos: bool = False) -> bytes:
        self._granule += samples_48k
        page = build_ogg_page(
            opus_packet,
            serial=self.serial,
            sequence=self._seq,
            granule_pos=self._granule,
            header_type=0x04 if eos else 0x00,
        )
        self._seq += 1
        return page


def compute_rms_level(pcm_s16le: bytes) -> float:
    count = len(pcm_s16le) // 2
    if count == 0:
        return 0.0
    samples = struct.unpack(f"<{count}h", pcm_s16le[: count * 2])
    mean_sq = sum(s * s for s in samples) / count
    rms = math.sqrt(mean_sq) / 32768.0
    return max(0.0, min(1.0, rms * 3.0))


def parse_asr_ndjson_line(line: str) -> dict | None:
    text = line.strip()
    if not text:
        return None
    try:
        obj = json.loads(text)
    except json.JSONDecodeError:
        return None
    if not isinstance(obj, dict):
        return None
    if "transcript" in obj or "text" in obj:
        return {
            "type": "transcript",
            "text": str(obj.get("transcript") or obj.get("text") or ""),
            "isFinal": bool(obj.get("final") or obj.get("is_final") or obj.get("isFinal")),
        }
    if obj.get("type") == "ack" or obj.get("ack"):
        return {"type": "ack"}
    return {"type": str(obj.get("type") or "event"), "raw": obj}


class DictationSession:
    """Captures microphone PCM via pw-record/parec, encodes Opus, and emits Ogg/Opus pages."""

    def __init__(
        self,
        *,
        on_level: Callable[[float], None] | None = None,
        on_chunk: Callable[[bytes], None] | None = None,
        on_finish: Callable[[bytes], None] | None = None,
        device: str | None = None,
    ) -> None:
        self._on_level = on_level
        self._on_chunk = on_chunk
        self._on_finish = on_finish
        self._device = device
        self._proc: subprocess.Popen[bytes] | None = None
        self._thread: threading.Thread | None = None
        self._stop_event = threading.Event()
        self._cancelled = False
        self._captured = bytearray()

    @staticmethod
    def _build_capture_cmd(device: str | None) -> list[str] | None:
        pw = shutil.which("pw-record")
        if pw:
            cmd = [pw, "--format", "s16", "--rate", str(DICTATION_SAMPLE_RATE), "--channels", "1"]
            if device:
                cmd += ["--target", device]
            cmd.append("-")
            return cmd
        parec = shutil.which("parec")
        if parec:
            cmd = [parec, "--format=s16le", f"--rate={DICTATION_SAMPLE_RATE}", "--channels=1"]
            if device:
                cmd += ["-d", device]
            return cmd
        return None

    def start(self) -> bool:
        cmd = self._build_capture_cmd(self._device)
        if not cmd:
            return False
        self._stop_event.clear()
        self._cancelled = False
        self._captured.clear()
        self._proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()
        return True

    def _run(self) -> None:
        assert self._proc is not None and self._proc.stdout is not None
        try:
            with MuseOpusEncoder(DICTATION_SAMPLE_RATE, DICTATION_BITRATE) as enc:
                muxer = OggOpusMuxer(DICTATION_SAMPLE_RATE, 1, pre_skip_48k=enc.lookahead_48k)
                for hdr in muxer.header_pages():
                    self._captured.extend(hdr)
                    if self._on_chunk:
                        self._on_chunk(hdr)
                buf = bytearray()
                while not self._stop_event.is_set():
                    data = self._proc.stdout.read(DICTATION_FRAME_BYTES)
                    if not data:
                        break
                    buf.extend(data)
                    while len(buf) >= DICTATION_FRAME_BYTES:
                        frame = bytes(buf[:DICTATION_FRAME_BYTES])
                        del buf[:DICTATION_FRAME_BYTES]
                        if self._on_level:
                            self._on_level(compute_rms_level(frame))
                        opus_pkt = enc.encode(frame, DICTATION_FRAME_SAMPLES)
                        page = muxer.packet_page(opus_pkt, samples_48k=960)
                        self._captured.extend(page)
                        if self._on_chunk:
                            self._on_chunk(page)
                if not self._cancelled and buf:
                    padded = bytes(buf) + b"\x00" * (DICTATION_FRAME_BYTES - len(buf))
                    opus_pkt = enc.encode(padded, DICTATION_FRAME_SAMPLES)
                    eos_page = muxer.packet_page(opus_pkt, samples_48k=960, eos=True)
                    self._captured.extend(eos_page)
                    if self._on_chunk:
                        self._on_chunk(eos_page)
        finally:
            self._terminate_proc()
            if not self._cancelled and self._on_finish:
                self._on_finish(bytes(self._captured))

    def _terminate_proc(self) -> None:
        if self._proc is not None:
            try:
                self._proc.terminate()
                self._proc.wait(timeout=2)
            except Exception:
                try:
                    self._proc.kill()
                except Exception:
                    pass
            self._proc = None

    def stop(self) -> None:
        self._stop_event.set()
        self._terminate_proc()
        if self._thread is not None:
            self._thread.join(timeout=3)
            self._thread = None

    def cancel(self) -> None:
        self._cancelled = True
        self.stop()

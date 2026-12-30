import struct
import wave
from pathlib import Path

import numpy as np

from core.loader import BasePlugin


def bytes_to_bits(data):
    """Convert raw bytes into a 1D NumPy array of 0s and 1s (big-endian bit order)."""
    return np.unpackbits(np.frombuffer(data, dtype=np.uint8))


def bits_to_bytes(bits):
    """Pack a 1D NumPy array of 0s and 1s back into raw bytes."""
    return np.packbits(bits.astype(np.uint8)).tobytes()


class AudioPlugin(BasePlugin):
    name = "audio"
    supported_mimes = ["audio/wav", "audio/x-wav"]
    LENGTH_HEADER_SIZE = 4  # 4-byte unsigned big-endian payload length

    def _read_wav_pcm16(self, file_path):
        path = Path(file_path)
        if not path.is_file():
            raise FileNotFoundError(f"Audio file not found: {path}")

        try:
            with wave.open(str(path), "rb") as wav:
                if wav.getcomptype() != "NONE":
                    raise ValueError(
                        f"Unsupported WAV compression: {wav.getcomptype()}. Only uncompressed PCM is supported."
                    )
                if wav.getsampwidth() != 2:
                    raise ValueError(
                        f"Unsupported sample width: {wav.getsampwidth() * 8}-bit. Only 16-bit PCM WAV is supported."
                    )
                params = wav.getparams()
                raw_frames = wav.readframes(params.nframes)
        except (wave.Error, EOFError) as error:
            raise ValueError(f"Invalid or corrupted WAV file: {error}") from error

        # Little-endian uint16 view preserves exact 16-bit two's complement bit patterns
        samples = np.frombuffer(raw_frames, dtype="<u2").copy()
        if samples.size == 0:
            raise ValueError("WAV file contains no audio samples.")

        return params, samples

    def analyze(self, file_path):
        params, samples = self._read_wav_pcm16(file_path)
        total_samples = int(samples.size)
        capacity_bytes = max(0, (total_samples // 8) - self.LENGTH_HEADER_SIZE)
        duration_sec = params.nframes / params.framerate if params.framerate > 0 else 0.0
        lsb_ones_ratio = float(np.mean(samples & np.uint16(1)))

        return {
            "channels": params.nchannels,
            "sample_width_bits": params.sampwidth * 8,
            "sample_rate_hz": params.framerate,
            "frames": params.nframes,
            "duration_seconds": round(duration_sec, 2),
            "total_samples": total_samples,
            "lsb_capacity_bits": total_samples,
            "lsb_capacity_bytes": capacity_bytes,
            "lsb_ones_ratio": round(lsb_ones_ratio, 4),
        }

    def embed(self, carrier_path, payload_bytes, output_path):
        if not isinstance(payload_bytes, bytes):
            raise TypeError("payload_bytes must be raw bytes.")

        out_path = Path(output_path)
        if out_path.suffix.lower() != ".wav":
            raise ValueError("Output file must be a lossless .wav file.")

        params, samples = self._read_wav_pcm16(carrier_path)
        packet = struct.pack(">I", len(payload_bytes)) + payload_bytes
        bits = bytes_to_bits(packet)

        if bits.size > samples.size:
            max_payload = max(0, (samples.size // 8) - self.LENGTH_HEADER_SIZE)
            raise ValueError(
                f"Payload too large: {len(payload_bytes)} bytes exceeds capacity of {max_payload} bytes."
            )

        mask = np.uint16(0xFFFE)
        samples[: bits.size] = (samples[: bits.size] & mask) | bits.astype(np.uint16)

        out_path.parent.mkdir(parents=True, exist_ok=True)
        with wave.open(str(out_path), "wb") as wav_out:
            wav_out.setparams(params)
            wav_out.writeframes(samples.tobytes())

        used_percent = (bits.size / samples.size) * 100
        return {
            "output_path": str(out_path),
            "payload_bytes": len(payload_bytes),
            "bits_embedded": int(bits.size),
            "capacity_bits": int(samples.size),
            "used_percent": round(used_percent, 2),
        }

    def extract(self, stego_path):
        _, samples = self._read_wav_pcm16(stego_path)
        if samples.size < self.LENGTH_HEADER_SIZE * 8:
            raise ValueError("Audio file is too small to contain a hidden payload header.")

        header_bits = samples[:32] & np.uint16(1)
        (payload_len,) = struct.unpack(">I", bits_to_bytes(header_bits))

        total_bits_needed = 32 + (payload_len * 8)
        if total_bits_needed > samples.size:
            raise ValueError(
                "No valid hidden payload found (length header exceeds audio capacity)."
            )

        payload_bits = samples[32:total_bits_needed] & np.uint16(1)
        return bits_to_bytes(payload_bits)
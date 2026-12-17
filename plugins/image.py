import struct
from pathlib import Path

import numpy as np
from PIL import Image

from core.loader import BasePlugin


def bytes_to_bits(data):
    """Convert raw bytes into a 1D NumPy array of 0s and 1s (uint8)."""
    byte_array = np.frombuffer(data, dtype=np.uint8)
    return np.unpackbits(byte_array)


def bits_to_bytes(bits):
    """Convert a 1D NumPy array of 0s and 1s back into raw bytes."""
    return np.packbits(bits).tobytes()


class ImagePlugin(BasePlugin):
    """Steganography and basic analysis plugin for lossless PNG/BMP images."""

    name = "image"
    supported_mimes = ["image/png", "image/bmp"]

    def analyze(self, file_path):
        """Return image dimensions, LSB capacity, and LSB 1-bit ratio."""
        with Image.open(file_path) as img:
            original_mode = img.mode
            width, height = img.size
            rgb_img = img.convert("RGB")
            pixels = np.array(rgb_img, dtype=np.uint8)

        flat = pixels.flatten()
        capacity_bits = len(flat)
        capacity_bytes = max(0, (capacity_bits - 32) // 8)
        lsb_ones_ratio = round(float(np.mean(flat & np.uint8(1))), 4)

        return {
            "width": width,
            "height": height,
            "mode": original_mode,
            "capacity_bits": capacity_bits,
            "capacity_bytes": capacity_bytes,
            "lsb_ones_ratio": lsb_ones_ratio,
        }

    def embed(self, carrier_path, payload_bytes, output_path, **kwargs):
        """Hide payload_bytes inside the LSBs of an RGB PNG or BMP image."""
        if not isinstance(payload_bytes, bytes):
            raise TypeError("payload_bytes must be raw bytes (e.g., b'hello').")

        out_path = Path(output_path)
        if out_path.suffix.lower() not in (".png", ".bmp"):
            raise ValueError(
                f"Lossy or unsupported output format '{out_path.suffix}'. Use .png or .bmp."
            )

        with Image.open(carrier_path) as img:
            rgb_img = img.convert("RGB")
            pixels = np.array(rgb_img, dtype=np.uint8)

        flat = pixels.flatten()
        packet = struct.pack(">I", len(payload_bytes)) + payload_bytes
        bits = bytes_to_bits(packet)

        if len(bits) > len(flat):
            raise ValueError(
                f"Payload too large: need {len(bits)} bits, image holds {len(flat)} bits."
            )

        # Clear the last bit with 0xFE (11111110), then write our secret bit with |
        flat[: len(bits)] = (flat[: len(bits)] & np.uint8(0xFE)) | bits
        stego_pixels = flat.reshape(pixels.shape)

        out_path.parent.mkdir(parents=True, exist_ok=True)
        Image.fromarray(stego_pixels).save(out_path)

        return {
            "output_path": str(out_path),
            "payload_bytes": len(payload_bytes),
            "bits_embedded": len(bits),
            "capacity_bits": len(flat),
            "used_percent": round((len(bits) / len(flat)) * 100, 2),
        }

    def extract(self, stego_path, **kwargs):
        """Recover hidden payload bytes from the LSBs of a PNG or BMP image."""
        with Image.open(stego_path) as img:
            rgb_img = img.convert("RGB")
            pixels = np.array(rgb_img, dtype=np.uint8)

        flat = pixels.flatten()
        if len(flat) < 32:
            raise ValueError("Image is too small to contain a StegProbe length header.")

        # Read the first 32 LSBs to recover the 4-byte payload length
        length_bits = flat[:32] & np.uint8(1)
        (payload_length,) = struct.unpack(">I", bits_to_bytes(length_bits))

        total_bits = 32 + (payload_length * 8)
        if total_bits > len(flat):
            raise ValueError(
                f"Invalid or corrupted payload length ({payload_length} bytes). "
                "This image may not contain hidden data."
            )

        payload_bits = flat[32:total_bits] & np.uint8(1)
        return bits_to_bytes(payload_bits)
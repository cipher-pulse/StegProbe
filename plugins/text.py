import struct
from pathlib import Path

from core.loader import BasePlugin

ZERO_BIT = "\u200b"            # Zero-Width Space (bit 0)
ONE_BIT = "\u200c"             # Zero-Width Non-Joiner (bit 1)
MARKER_START = "\u2060\u200d"  # Word Joiner + Zero-Width Joiner
MARKER_END = "\u200d\u2060"    # Zero-Width Joiner + Word Joiner
ZERO_WIDTH_CHARS = {ZERO_BIT, ONE_BIT, "\u200d", "\u2060"}
LENGTH_HEADER_SIZE = 4
LENGTH_HEADER_BITS = LENGTH_HEADER_SIZE * 8  # 32 bits


def _bytes_to_zw(data):
    """Encode raw bytes into zero-width Unicode characters (MSB-first per byte)."""
    return "".join(
        ZERO_BIT if bit == "0" else ONE_BIT
        for byte in data
        for bit in f"{byte:08b}"
    )


def _zw_to_bytes(bit_string):
    """Decode a string of '0'/'1' characters (multiple of 8) into raw bytes."""
    if len(bit_string) % 8 != 0:
        raise ValueError("Corrupted zero-width bit stream (length is not a multiple of 8).")
    return bytes(int(bit_string[i : i + 8], 2) for i in range(0, len(bit_string), 8))


class TextPlugin(BasePlugin):
    name = "text"
    supported_mimes = ["text/plain"]

    def _read_text(self, file_path):
        """Read a UTF-8 text file without altering line endings."""
        raw = Path(file_path).read_bytes()
        try:
            return raw.decode("utf-8"), len(raw)
        except UnicodeDecodeError as error:
            raise ValueError(f"Only valid UTF-8 text files are supported: {error}") from error

    def _find_block(self, text):
        """Return (start_idx, end_idx) of the last marked hidden block, or None."""
        end_idx = text.rfind(MARKER_END)
        if end_idx == -1:
            return None
        start_idx = text.rfind(MARKER_START, 0, end_idx)
        if start_idx == -1:
            return None
        return start_idx, end_idx

    def analyze(self, file_path):
        text, size_bytes = self._read_text(file_path)
        zw_count = sum(1 for ch in text if ch in ZERO_WIDTH_CHARS)
        char_count = len(text)
        zw_ratio = round(zw_count / char_count, 4) if char_count > 0 else 0.0
        hidden_marker_found = self._find_block(text) is not None

        return {
            "file_size_bytes": size_bytes,
            "character_count": char_count,
            "line_count": len(text.splitlines()),
            "zero_width_chars": zw_count,
            "zero_width_ratio": zw_ratio,
            "hidden_marker_found": hidden_marker_found,
        }

    def embed(self, file_path, payload_bytes, output_path):
        if not isinstance(payload_bytes, bytes):
            raise TypeError("payload_bytes must be raw bytes.")

        out_path = Path(output_path)
        if out_path.suffix.lower() != ".txt":
            raise ValueError("Output file must use the .txt extension.")

        text, _ = self._read_text(file_path)
        if self._find_block(text) is not None:
            raise ValueError("Carrier text file already contains a hidden StegProbe block.")

        packet = struct.pack(">I", len(payload_bytes)) + payload_bytes
        zw_stream = _bytes_to_zw(packet)
        stego_text = text + MARKER_START + zw_stream + MARKER_END
        stego_bytes = stego_text.encode("utf-8")

        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_bytes(stego_bytes)

        return {
            "output_path": str(out_path),
            "payload_bytes": len(payload_bytes),
            "bits_embedded": len(zw_stream),
            "zero_width_chars_added": len(zw_stream) + len(MARKER_START) + len(MARKER_END),
            "output_size_bytes": len(stego_bytes),
        }

    def extract(self, file_path):
        text, _ = self._read_text(file_path)
        bounds = self._find_block(text)
        if bounds is None:
            raise ValueError("No hidden StegProbe block found in this text file.")

        start_idx, end_idx = bounds
        raw_stream = text[start_idx + len(MARKER_START) : end_idx]

        bits = []
        for ch in raw_stream:
            if ch == ZERO_BIT:
                bits.append("0")
            elif ch == ONE_BIT:
                bits.append("1")
            else:
                raise ValueError("Corrupted zero-width stream (unexpected character inside markers).")

        bit_string = "".join(bits)
        if len(bit_string) < LENGTH_HEADER_BITS:
            raise ValueError("Hidden text block is too short to contain a length header.")

        (payload_len,) = struct.unpack(">I", _zw_to_bytes(bit_string[:LENGTH_HEADER_BITS]))
        expected_total_bits = LENGTH_HEADER_BITS + (payload_len * 8)
        if len(bit_string) != expected_total_bits:
            raise ValueError("Hidden text block length mismatch (data may be truncated or tampered).")

        return _zw_to_bytes(bit_string[LENGTH_HEADER_BITS:])
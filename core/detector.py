from pathlib import Path
import magic

MAGIC_SIGNATURES = {
    b"\x89PNG\r\n\x1a\n": "image/png",
    b"BM": "image/bmp",
    b"%PDF-": "application/pdf",
    b"PK\x03\x04": "application/zip",
}

EXTENSION_TO_MIME = {
    ".png": "image/png",
    ".bmp": "image/bmp",
    ".wav": "audio/wav",
    ".txt": "text/plain",
    ".pdf": "application/pdf",
    ".zip": "application/zip",
}


def detect_file(file_path):
    path = Path(file_path)

    if not path.is_file():
        raise FileNotFoundError(f"File not found: {path}")

    with open(path, "rb") as f:
        header = f.read(16)

    detected_type = None

    for signature, mime_type in MAGIC_SIGNATURES.items():
        if header.startswith(signature):
            detected_type = mime_type
            break

    # WAV files start with "RIFF" (bytes 0-3) and have "WAVE" at bytes 8-11
    if detected_type is None and header[:4] == b"RIFF" and header[8:12] == b"WAVE":
        detected_type = "audio/wav"

    # Fallback to python-magic for plain text or other formats
    if detected_type is None:
        raw_mime = magic.from_file(str(path), mime=True)
        detected_type = "audio/wav" if raw_mime == "audio/x-wav" else raw_mime

    ext = path.suffix.lower()
    expected_mime = EXTENSION_TO_MIME.get(ext)
    extension_mismatch = False

    if expected_mime is not None and expected_mime != detected_type:
        extension_mismatch = True

    return {
        "file_name": path.name,
        "true_mime": detected_type,
        "magic_hex": header[:8].hex(" ").upper(),
        "extension": ext,
        "extension_mismatch": extension_mismatch,
    }
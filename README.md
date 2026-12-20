# StegProbe

Modular, plugin-based steganography and digital forensics CLI toolkit built in Python.

## Current Features (Mid-Evaluation)
- **Magic-Byte Format Detection (`core/detector.py`):** Identifies true MIME types from raw file headers (PNG, BMP, PDF, ZIP, split `RIFF`/`WAVE` WAV headers), falls back to `python-magic` for plain text/other files, and flags `extension_mismatch` when a filename extension lies.
- **Dynamic Plugin Loader (`core/loader.py`):** Defines the `BasePlugin` blueprint and auto-discovers subclasses inside `plugins/` using `importlib` and `inspect`.
- **Image LSB Plugin v1 (`plugins/image.py`):** Unencrypted RGB Least Significant Bit (LSB) `embed()`, `extract()`, and basic `analyze()` for lossless PNG/BMP files (with a 4-byte length header, `0xFE` uint8 masking, capacity checks, and lossy-format guards).
- **CLI Entrypoint (`main.py`):** Unified `argparse` interface with `detect`, `analyze`, `embed`, and `extract` subcommands.

## Planned (Final Phase)
- Authenticated encryption (`crypto.py`: KDF, AES-GCM, key-seeded CSPRNG bit scattering, CRC32 packet header)
- 16-bit PCM WAV audio plugin (`plugins/audio.py`)
- Zero-width Unicode text plugin (`plugins/text.py`)
- Deeper forensic scanners (`core/forensics.py`: EOF trailing data, RGB stats, bit-plane slicing, FFT/PDF checks)
- Automated unit tests (`python -m pytest`)

## Setup (Windows PowerShell)
```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install Pillow numpy cryptography pytest python-magic-bin
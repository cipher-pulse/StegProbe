# StegProbe

A Python CLI tool (work in progress) for file format detection and basic steganography analysis using a plugin-based structure.

## Progress So Far (Mid-Evaluation)
- **Format Detector (`core/detector.py`):** Reads the first 16 raw bytes (`"rb"` mode) to detect PNG, BMP, PDF, ZIP, and WAV (`RIFF`/`WAVE`) files, falls back to `python-magic` for text/other files, and flags fake file extensions (`extension_mismatch`).
- **Plugin Blueprint & Loader (`core/loader.py`):** Defines `BasePlugin` (`analyze`, `embed`, `extract`) and scans `plugins/` automatically with `importlib` and `inspect`.
- **Image Plugin (`plugins/image.py` — WIP):** Helper functions for converting bytes to/from bit arrays with NumPy *(update this line if you pushed `ImagePlugin` v1)*.
- **Basic CLI (`main.py` — WIP):** Supports `detect` and `analyze` commands using `argparse`.

## Planned Next (Final Phase)
- Wire `embed` and `extract` commands into `main.py`
- Encryption (`crypto.py`: KDF, AES-GCM, integrity check)
- Audio (WAV) and Text (zero-width Unicode) plugins
- Deeper forensic checks and unit tests (`python -m pytest`)

## Setup (Windows PowerShell)
```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install Pillow numpy cryptography pytest python-magic-bin
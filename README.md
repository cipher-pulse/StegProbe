# StegProbe

A Python CLI tool (work in progress) for file format detection and basic steganography analysis using a plugin-based structure.

## Progress So Far (Mid-Evaluation)
- **Format Detector (`core/detector.py`):** Reads the first 16 raw bytes (`"rb"` mode) to detect PNG, BMP, PDF, ZIP, and WAV (`RIFF`/`WAVE`) files, falls back to `python-magic` for text/other files, and flags fake file extensions (`extension_mismatch`).
- **Plugin Blueprint & Loader (`core/loader.py`):** Defines `BasePlugin` (`analyze`, `embed`, `extract`) and scans `plugins/` automatically with `importlib` and `inspect`.
- **Image Plugin (`plugins/image.py` — WIP):** Implements NumPy helper functions (`bytes_to_bits()` and `bits_to_bytes()`) to convert raw bytes into 1D bit arrays and back.
- **Basic CLI (`main.py` — WIP):** Supports `detect` and `analyze` commands using `argparse`.

## Setup (Windows PowerShell)
```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install Pillow numpy cryptography pytest python-magic-bin
```
*(Used `python -m pip` and `python -m pytest` because Windows Application Control blocked `.exe` wrappers.)*

## Usage (Current)
```powershell
python main.py detect path/to/file
python main.py analyze path/to/file
```
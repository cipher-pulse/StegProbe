import argparse
import json
import sys
from pathlib import Path

from core.detector import detect_file
from core.loader import get_plugin_for_mime


def handle_detect(args):
    """Detect a file's true MIME type via magic bytes."""
    info = detect_file(args.file)
    print(json.dumps(info, indent=2))


def handle_analyze(args):
    """Run format detection plus the matching plugin's analyze() method."""
    info = detect_file(args.file)
    plugin = get_plugin_for_mime(info["true_mime"])

    report = {"detection": info}
    if plugin is not None:
        report["plugin"] = plugin.name
        report["analysis"] = plugin.analyze(args.file)
    else:
        report["plugin"] = None
        report["analysis"] = "No plugin supports this file format yet."

    print(json.dumps(report, indent=2))


def handle_embed(args):
    """Hide a text message or file payload inside a carrier file."""
    info = detect_file(args.carrier)
    plugin = get_plugin_for_mime(info["true_mime"])
    if plugin is None:
        raise ValueError(f"No plugin supports format '{info['true_mime']}'.")

    if args.message is not None:
        payload_bytes = args.message.encode("utf-8")
    else:
        payload_path = Path(args.payload)
        if not payload_path.is_file():
            raise FileNotFoundError(f"Payload file not found: {payload_path}")
        payload_bytes = payload_path.read_bytes()

    result = plugin.embed(args.carrier, payload_bytes, args.output)
    print(json.dumps(result, indent=2))


def handle_extract(args):
    """Extract hidden payload bytes from a stego file."""
    info = detect_file(args.stego)
    plugin = get_plugin_for_mime(info["true_mime"])
    if plugin is None:
        raise ValueError(f"No plugin supports format '{info['true_mime']}'.")

    data = plugin.extract(args.stego)

    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_bytes(data)
        print(
            json.dumps(
                {"output_path": str(out_path), "bytes_extracted": len(data)},
                indent=2,
            )
        )
    else:
        try:
            print(data.decode("utf-8"))
        except UnicodeDecodeError:
            print(f"Extracted {len(data)} binary bytes (use -o to save to a file).")
            print("Hex preview:", data[:32].hex(" ").upper())


def build_parser():
    """Define StegProbe's CLI commands and arguments."""
    parser = argparse.ArgumentParser(
        prog="stegprobe",
        description="Multi-format steganography and digital forensics toolkit.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    # detect
    detect_parser = subparsers.add_parser("detect", help="Detect true file type via magic bytes")
    detect_parser.add_argument("file", help="Path to the file to inspect")
    detect_parser.set_defaults(func=handle_detect)

    # analyze
    analyze_parser = subparsers.add_parser("analyze", help="Inspect file type and run plugin analysis")
    analyze_parser.add_argument("file", help="Path to the file to analyze")
    analyze_parser.set_defaults(func=handle_analyze)

    # embed
    embed_parser = subparsers.add_parser("embed", help="Hide a message or file inside a carrier")
    embed_parser.add_argument("carrier", help="Path to the cover file (PNG/BMP)")
    embed_parser.add_argument("output", help="Path for the output stego file (PNG/BMP)")
    group = embed_parser.add_mutually_exclusive_group(required=True)
    group.add_argument("-m", "--message", help="Secret text message to hide")
    group.add_argument("-p", "--payload", help="Path to a secret file to hide")
    embed_parser.set_defaults(func=handle_embed)

    # extract
    extract_parser = subparsers.add_parser("extract", help="Recover hidden data from a stego file")
    extract_parser.add_argument("stego", help="Path to the stego file")
    extract_parser.add_argument("-o", "--output", help="Optional path to save extracted bytes")
    extract_parser.set_defaults(func=handle_extract)

    return parser


def main():
    parser = build_parser()
    args = parser.parse_args()
    try:
        args.func(args)
    except (FileNotFoundError, ValueError, TypeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
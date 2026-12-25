import argparse
from pathlib import Path

from core.crypto import pack_packet, unpack_packet
from core.detector import detect_file
from core.loader import get_plugin_for_mime


def main():
    parser = argparse.ArgumentParser(
        description="StegProbe - file detection, analysis, and steganography CLI"
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    # Command 1: detect
    detect_parser = subparsers.add_parser(
        "detect", help="Detect true file type using magic bytes"
    )
    detect_parser.add_argument("file", help="Path to the file to check")

    # Command 2: analyze
    analyze_parser = subparsers.add_parser(
        "analyze", help="Detect file type and run plugin analysis"
    )
    analyze_parser.add_argument("file", help="Path to the file to analyze")

    # Command 3: embed
    embed_parser = subparsers.add_parser(
        "embed", help="Hide a message or file inside a carrier file"
    )
    embed_parser.add_argument("file", help="Path to the carrier file (e.g., PNG/BMP)")
    embed_parser.add_argument("output", help="Path for the output stego file")
    payload_group = embed_parser.add_mutually_exclusive_group(required=True)
    payload_group.add_argument("-m", "--message", help="Secret text message to hide")
    payload_group.add_argument(
        "-p", "--payload", help="Path to a secret file whose bytes will be hidden"
    )
    embed_parser.add_argument(
        "--password", help="Optional password to encrypt the payload with AES-256-GCM"
    )

    # Command 4: extract
    extract_parser = subparsers.add_parser(
        "extract", help="Recover hidden payload data from a stego file"
    )
    extract_parser.add_argument("file", help="Path to the stego file")
    extract_parser.add_argument(
        "-o", "--out", help="Optional path to save extracted bytes as a file"
    )
    extract_parser.add_argument(
        "--password", help="Password if the hidden payload was encrypted"
    )

    args = parser.parse_args()

    try:
        info = detect_file(args.file)
    except FileNotFoundError as error:
        print("Error:", error)
        return

    print("File:", info["file_name"])
    print("True MIME:", info["true_mime"])
    print("Magic Hex:", info["magic_hex"])
    print("Extension:", info["extension"])
    print("Extension Mismatch:", info["extension_mismatch"])

    if args.command == "detect":
        return

    plugin = get_plugin_for_mime(info["true_mime"])
    if plugin is None:
        print("Plugin: None available yet for this format.")
        return

    print("Plugin:", plugin.name)

    if args.command == "analyze":
        try:
            result = plugin.analyze(args.file)
        except (OSError, ValueError) as error:
            print("Error analyzing file:", error)
            return

        for key, value in result.items():
            print(f"{key}: {value}")

    elif args.command == "embed":
        if args.message is not None:
            payload_bytes = args.message.encode("utf-8")
        else:
            payload_path = Path(args.payload)
            if not payload_path.is_file():
                print(f"Error: Payload file not found: {payload_path}")
                return
            payload_bytes = payload_path.read_bytes()

        try:
            packet = pack_packet(payload_bytes, password=args.password)
            result = plugin.embed(args.file, packet, args.output)
        except (OSError, ValueError, TypeError) as error:
            print("Error embedding payload:", error)
            return

        print("Original Payload Bytes:", len(payload_bytes))
        print("Encrypted:", args.password is not None)
        for key, value in result.items():
            print(f"{key}: {value}")

    elif args.command == "extract":
        try:
            packet = plugin.extract(args.file)
            payload = unpack_packet(packet, password=args.password)
        except (OSError, ValueError, TypeError) as error:
            print("Error extracting payload:", error)
            return

        print("Extracted Bytes:", len(payload))

        if args.out is not None:
            out_path = Path(args.out)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_bytes(payload)
            print("Saved Output:", out_path)
        else:
            print("Message:", payload.decode("utf-8", errors="replace"))


if __name__ == "__main__":
    main()
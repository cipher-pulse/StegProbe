import argparse
from core.detector import detect_file
from core.loader import get_plugin_for_mime


def main():
    parser = argparse.ArgumentParser(
        description="StegProbe - basic file detection and analysis CLI"
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    # Command 1: detect
    detect_parser = subparsers.add_parser("detect", help="Detect true file type using magic bytes")
    detect_parser.add_argument("file", help="Path to the file to check")

    # Command 2: analyze
    analyze_parser = subparsers.add_parser("analyze", help="Detect file type and run plugin analysis")
    analyze_parser.add_argument("file", help="Path to the file to analyze")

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

    if args.command == "analyze":
        plugin = get_plugin_for_mime(info["true_mime"])
        if plugin is None:
            print("Plugin: None available yet for this format.")
        else:
            print("Plugin:", plugin.name)
            result = plugin.analyze(args.file)
            for key, value in result.items():
                print(f"{key}: {value}")


if __name__ == "__main__":
    main()
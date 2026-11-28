
import re
from pathlib import Path


def extract_strings(file_path: str, min_length: int = 4) -> dict:
    """
    Extract readable ASCII and UTF-16LE strings.
    Does not execute the submitted file.
    """

    path = Path(file_path)

    if not path.exists() or not path.is_file():
        raise FileNotFoundError("File does not exist.")

    if path.stat().st_size > 100 * 1024 * 1024:
        raise ValueError("File exceeds the 100 MB analysis limit.")

    data = path.read_bytes()

    # Extract ASCII strings
    ascii_strings = re.findall(
        rb"[\x20-\x7E]{%d,}" % min_length,
        data
    )

    # Extract UTF-16 little-endian strings
    utf16_strings = re.findall(
        rb"(?:[\x20-\x7E]\x00){%d,}" % min_length,
        data
    )

    decoded_ascii = [
        item.decode("ascii", errors="replace")
        for item in ascii_strings
    ]

    decoded_utf16 = [
        item.decode("utf-16le", errors="replace")
        for item in utf16_strings
    ]

    all_strings = sorted(
        set(decoded_ascii + decoded_utf16)
    )

    return {
        "filename": path.name,
        "total_strings": len(all_strings),
        "ascii_count": len(decoded_ascii),
        "utf16_count": len(decoded_utf16),
        "strings": all_strings
    }

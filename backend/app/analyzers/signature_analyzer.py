
from pathlib import Path

FILE_SIGNATURES = {
    "PE/DOS executable": b"MZ",
    "PDF document": b"%PDF",
    "PNG image": b"\x89PNG\r\n\x1a\n",
    "JPEG image": b"\xff\xd8\xff",
    "GIF image": b"GIF8",
    "ZIP archive": b"PK\x03\x04"
}


def identify_file_signature(file_path: str) -> dict:

    path = Path(file_path)

    if not path.exists() or not path.is_file():
        raise FileNotFoundError("File does not exist.")

    with path.open("rb") as file:
        header = file.read(16)

    detected_type = "Unknown"

    for file_type, signature in FILE_SIGNATURES.items():
        if header.startswith(signature):
            detected_type = file_type
            break

    return {
        "filename": path.name,
        "extension": path.suffix.lower(),
        "detected_type": detected_type,
        "header_hex": header.hex(),
        "signature_matched": detected_type != "Unknown"
    }

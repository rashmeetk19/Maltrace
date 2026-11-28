
from pathlib import Path

from app.analyzers.signature_analyzer import (
    identify_file_signature
)

EXPECTED_EXTENSIONS = {
    "PE/DOS executable": [".exe", ".dll", ".sys"],
    "PDF document": [".pdf"],
    "PNG image": [".png"],
    "JPEG image": [".jpg", ".jpeg"],
    "GIF image": [".gif"],
    "ZIP archive": [".zip"]
}


def validate_file(file_path: str) -> dict:

    path = Path(file_path)

    result = identify_file_signature(file_path)

    detected_type = result["detected_type"]
    extension = path.suffix.lower()

    expected = EXPECTED_EXTENSIONS.get(detected_type, [])

    if not expected:
        status = "unknown_format"
    elif extension in expected:
        status = "match"
    else:
        status = "extension_mismatch"

    return {
        "filename": path.name,
        "extension": extension,
        "detected_type": detected_type,
        "expected_extensions": expected,
        "validation_status": status
    }

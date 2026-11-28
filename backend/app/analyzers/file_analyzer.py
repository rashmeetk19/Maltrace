
import hashlib
import mimetypes
from pathlib import Path


def calculate_hashes(file_path: str) -> dict:
    """
    Calculate MD5 and SHA-256 hashes of a file.
    Reads the file in chunks to handle large files.
    """

    md5_hash = hashlib.md5()
    sha256_hash = hashlib.sha256()

    with open(file_path, "rb") as file:
        while chunk := file.read(4096):
            md5_hash.update(chunk)
            sha256_hash.update(chunk)

    return {
        "md5": md5_hash.hexdigest(),
        "sha256": sha256_hash.hexdigest()
    }


def analyze_file(file_path: str) -> dict:
    """
    Perform basic static file identification and hashing.
    Does not execute the submitted file.
    """

    path = Path(file_path)

    if not path.exists() or not path.is_file():
        raise FileNotFoundError("File does not exist.")

    hashes = calculate_hashes(str(path))

    return {
        "filename": path.name,
        "file_size": path.stat().st_size,
        "extension": path.suffix.lower(),
        "mime_type": mimetypes.guess_type(path.name)[0],
        "hashes": hashes,
        "analysis_type": "static",
        "execution_performed": False
    }

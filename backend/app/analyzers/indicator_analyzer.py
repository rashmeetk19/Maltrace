
import re
from pathlib import Path

from app.analyzers.strings_analyzer import extract_strings


PATTERNS = {
    "urls": r"https?://[^\s\"'<>]+",

    "ipv4_addresses": r"\b(?:\d{1,3}\.){3}\d{1,3}\b",

    "email_addresses": (
        r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
    ),

    "windows_commands": (
        r"\b(?:cmd\.exe|powershell\.exe|wscript\.exe|"
        r"cscript\.exe|rundll32\.exe|regsvr32\.exe)\b"
    ),

    "registry_paths": (
        r"\b(?:HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|"
        r"HKLM|HKCU)\\[^\s\"']+"
    )
}


def extract_indicators(file_path: str) -> dict:

    path = Path(file_path)

    if not path.exists() or not path.is_file():
        raise FileNotFoundError("File does not exist.")

    string_result = extract_strings(file_path)

    indicators = {}

    for category, pattern in PATTERNS.items():

        matches = []

        for item in string_result["strings"]:

            found = re.findall(
                pattern,
                item,
                flags=re.IGNORECASE
            )

            matches.extend(found)

        indicators[category] = sorted(set(matches))

    return {
        "filename": path.name,
        "indicators": indicators,
        "indicator_counts": {
            category: len(values)
            for category, values in indicators.items()
        },
        "interpretation": (
            "Indicators require investigation. "
            "Their presence alone does not prove malicious activity."
        )
    }

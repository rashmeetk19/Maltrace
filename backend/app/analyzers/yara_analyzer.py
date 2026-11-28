
from pathlib import Path
import yara


RULES_PATH = (
    Path(__file__).resolve().parent.parent
    / "rules"
    / "maltrace_basic.yar"
)


def analyze_yara(file_path: str) -> dict:
    path = Path(file_path)

    if not path.exists() or not path.is_file():
        raise FileNotFoundError("File does not exist.")

    if not RULES_PATH.exists():
        raise FileNotFoundError("YARA rules file does not exist.")

    rules = yara.compile(filepath=str(RULES_PATH))

    matches = rules.match(str(path))

    matching_rules = []

    for match in matches:
        matching_rules.append({
            "rule": match.rule,
            "metadata": match.meta
        })

    return {
        "filename": path.name,
        "yara_match": len(matching_rules) > 0,
        "matching_rules": matching_rules,
        "total_matches": len(matching_rules)
    }

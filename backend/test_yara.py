
from pathlib import Path
import yara

RULES_PATH = Path("app/rules/maltrace_basic.yar")

rules = yara.compile(filepath=str(RULES_PATH))

test_files = [
    Path("samples/yara_test.txt"),
    Path(r"C:\Windows\System32\notepad.exe")
]

for file_path in test_files:
    print(f"\nAnalysing: {file_path.name}")

    matches = rules.match(str(file_path))

    if matches:
        for match in matches:
            print("Matched rule:", match.rule)
    else:
        print("No YARA rules matched.")

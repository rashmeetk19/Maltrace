
from app.analyzers.yara_analyzer import analyze_yara

test_files = [
    "samples/yara_test.txt",
    r"C:\Windows\System32\notepad.exe"
]

for file_path in test_files:
    print("\n========== MALTRACE YARA ANALYSIS ==========")

    result = analyze_yara(file_path)

    print("Filename:", result["filename"])
    print("YARA Match:", result["yara_match"])
    print("Total Matches:", result["total_matches"])
    print("Matching Rules:", result["matching_rules"])

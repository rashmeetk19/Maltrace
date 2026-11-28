
from app.services.analysis_service import run_static_analysis
from app.services.evidence_service import build_evidence_records


file_path = r"C:\Windows\System32\notepad.exe"

# Run static analysis
report = run_static_analysis(file_path)

# Generate evidence records
evidence = build_evidence_records(report)

print("\n========== MALTRACE EVIDENCE SUMMARY ==========")
print("Filename:", report["filename"])
print("Total evidence records:", len(evidence))

print("\n========== CONTEXT VERIFICATION ==========")

for item in evidence:
    if item["evidence_type"] == "imported_function":
        print("Function:", item["value"])
        print("DLL:", item["context"].get("dll"))
        print("Source:", item["source_analyzer"])
        print("--------------------------------")
        break
else:
    print("No imported function evidence found.")

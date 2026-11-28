
from app.services.analysis_service import run_static_analysis
from app.services.evidence_service import build_evidence_records
from app.services.correlation_service import correlate_evidence


file_path = r"C:\Windows\System32\notepad.exe"

# Run analysis
report = run_static_analysis(file_path)

# Collect evidence
evidence = build_evidence_records(report)

# Correlate evidence
correlations = correlate_evidence(evidence)

print("\n========== MALTRACE CORRELATION REPORT ==========")

print("File:", report["filename"])
print("Evidence records:", len(evidence))
print("Correlations found:", len(correlations))

for item in correlations:
    print("\nRule:", item["rule_id"])
    print("Evidence IDs:", item["evidence_ids"])
    print("Relationship:", item["relationship_type"])
    print("Confidence:", item["confidence"])
    print("Explanation:", item["explanation"])
    print("Execution confirmed:", item["execution_confirmed"])

if not correlations:
    print("\nNo correlation rules matched.")
    print("This is a valid result.")

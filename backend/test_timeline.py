
from app.services.analysis_service import run_static_analysis
from app.services.evidence_service import build_evidence_records
from app.services.correlation_service import correlate_evidence
from app.services.timeline_service import build_investigation_timeline


file_path = r"C:\Windows\System32\notepad.exe"

# 1. Run static analysis
report = run_static_analysis(file_path)

# 2. Collect evidence
evidence = build_evidence_records(report)

# 3. Correlate evidence
correlations = correlate_evidence(evidence)

# 4. Build investigation timeline
timeline = build_investigation_timeline(
    evidence,
    correlations
)

print("\n========== MALTRACE INVESTIGATION TIMELINE ==========")

print("File:", report["filename"])
print("Evidence records:", len(evidence))
print("Correlations:", len(correlations))
print("Timeline events:", timeline["total_events"])

for event in timeline["events"][:15]:
    print("\nTimestamp:", event["timestamp"])
    print("Event:", event["event_type"])

    if event["event_type"] == "evidence_observed":
        print("Finding:", event["value"])
        print("Source:", event["source"])
    else:
        print("Rule:", event["rule_id"])
        print("Explanation:", event["explanation"])

    print("Evidence IDs:", event["related_evidence_ids"])

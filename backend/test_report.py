
import json

from app.services.analysis_service import run_static_analysis
from app.services.evidence_service import build_evidence_records
from app.services.correlation_service import correlate_evidence
from app.services.timeline_service import build_investigation_timeline
from app.services.report_service import (
    generate_investigation_report,
    save_report_json
)


file_path = r"C:\Windows\System32\notepad.exe"

# 1. Static analysis
analysis = run_static_analysis(file_path)

# 2. Evidence collection
evidence = build_evidence_records(analysis)

# 3. Evidence correlation
correlations = correlate_evidence(evidence)

# 4. Investigation timeline
timeline = build_investigation_timeline(
    evidence,
    correlations
)

# 5. Generate report
report = generate_investigation_report(
    analysis,
    evidence,
    correlations,
    timeline
)

# 6. Save JSON report
output_path = save_report_json(
    report,
    "reports/notepad_investigation_report.json"
)

print("\n========== MALTRACE REPORT ==========")

print("Filename:", report["file_identification"]["filename"])
print("SHA256:", report["file_identification"]["sha256"])
print("Evidence:", report["evidence"]["total_records"])
print("Correlations:", report["correlations"]["total_correlations"])
print(
    "Timeline events:",
    report["investigation_timeline"]["total_events"]
)

print("\nReport saved successfully:")
print(output_path)

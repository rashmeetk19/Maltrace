
from app.services.analysis_service import run_static_analysis
from app.services.evidence_service import build_evidence_records
from app.services.correlation_service import correlate_evidence
from app.services.timeline_service import build_investigation_timeline
from app.services.report_service import generate_investigation_report
from app.services.html_report_service import generate_html_report


file_path = r"C:\Windows\System32\notepad.exe"

analysis = run_static_analysis(file_path)

evidence = build_evidence_records(analysis)

correlations = correlate_evidence(evidence)

timeline = build_investigation_timeline(
    evidence,
    correlations
)

report = generate_investigation_report(
    analysis,
    evidence,
    correlations,
    timeline
)

output = generate_html_report(
    report,
    "reports/notepad_investigation_report.html"
)

print("\n========== MALTRACE HTML REPORT ==========")
print("File:", analysis["filename"])
print("Evidence:", len(evidence))
print("Correlations:", len(correlations))
print("HTML report generated:")
print(output)

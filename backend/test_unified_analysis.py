
import json

from app.services.analysis_service import run_static_analysis


file_path = r"C:\Windows\System32\notepad.exe"

report = run_static_analysis(file_path)

print("\n========== MALTRACE UNIFIED REPORT ==========")

print(json.dumps(report, indent=4))

print("\n========== ANALYSIS SUMMARY ==========")

print("Filename:", report["filename"])
print("Analysis type:", report["analysis_type"])
print("Execution performed:", report["execution_performed"])

print(
    "Successful analyzers:",
    len(report["analyzers"])
)

print(
    "Analyzer errors:",
    len(report["errors"])
)

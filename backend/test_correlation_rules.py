
from app.services.correlation_service import correlate_evidence


def fake_evidence(evidence_id, evidence_type, value):
    return {
        "evidence_id": evidence_id,
        "evidence_type": evidence_type,
        "value": value,
        "source_analyzer": "test",
        "source_file": "synthetic_test.exe",
        "context": {}
    }


test_records = [
    fake_evidence("E001", "windows_commands", "powershell.exe"),
    fake_evidence("E002", "imported_function", "CreateProcessW"),

    fake_evidence("E003", "registry_paths", "HKCU\\Software\\Test"),
    fake_evidence("E004", "imported_function", "RegCreateKeyExW"),

    fake_evidence("E005", "urls", "https://example.com"),
    fake_evidence("E006", "imported_function", "InternetOpenUrlW")
]

results = correlate_evidence(test_records)

print("Expected correlations: 3")
print("Actual correlations:", len(results))

for result in results:
    print(result["rule_id"])

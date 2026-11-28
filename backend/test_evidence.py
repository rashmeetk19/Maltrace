
import json

from app.models.evidence import create_evidence_record


evidence_items = []

evidence_items.append(
    create_evidence_record(
        evidence_type="imported_function",
        value="CreateProcessW",
        source_analyzer="pe_analyzer",
        source_file="notepad.exe",
        interpretation="Windows API associated with process creation."
    )
)

evidence_items.append(
    create_evidence_record(
        evidence_type="url",
        value="https://example.com",
        source_analyzer="indicator_analyzer",
        source_file="notepad.exe",
        interpretation="URL extracted from the file."
    )
)

evidence_items.append(
    create_evidence_record(
        evidence_type="yara_match",
        value="MALTRACE_PE_Header",
        source_analyzer="yara_analyzer",
        source_file="notepad.exe",
        interpretation="File matched a PE header detection rule."
    )
)


print("\n========== MALTRACE EVIDENCE RECORDS ==========")
print(json.dumps(evidence_items, indent=4))
print("\nTotal evidence records:", len(evidence_items))

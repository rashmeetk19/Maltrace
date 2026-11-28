
from datetime import datetime, timezone
from pathlib import Path
import json


def generate_investigation_report(
    analysis: dict,
    evidence: list,
    correlations: list,
    timeline: dict,
    risk_assessment: dict | None = None
) -> dict:

    file_info = analysis.get("file_information", {})
    hashes = file_info.get("hashes", {})

    if risk_assessment is None:
        risk_assessment = {
            "verdict": "NOT_ASSESSED",
            "risk_level": "unknown",
            "explanation": (
                "Risk assessment has not yet been connected "
                "to the investigation pipeline."
            ),
            "findings": [],
            "supporting_evidence_ids": [],
            "analysis_errors": []
        }

    return {
        "report_metadata": {
            "platform": "MALTRACE",
            "report_type": "Static Malware Investigation",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "report_version": "1.1"
        },

        "file_identification": {
            "filename": analysis.get("filename"),
            "file_size": file_info.get("file_size"),
            "extension": file_info.get("extension"),
            "mime_type": file_info.get("mime_type"),
            "md5": hashes.get("md5"),
            "sha256": hashes.get("sha256")
        },

        "analysis_summary": {
            "analysis_type": analysis.get("analysis_type"),
            "execution_performed": analysis.get(
                "execution_performed", False
            ),
            "successful_analyzers": len(
                analysis.get("analyzers", {})
            ),
            "analyzer_errors": analysis.get("errors", [])
        },

        "risk_assessment": risk_assessment,

        "analyzer_results": analysis.get("analyzers", {}),

        "evidence": {
            "total_records": len(evidence),
            "records": evidence
        },

        "correlations": {
            "total_correlations": len(correlations),
            "records": correlations
        },

        "investigation_timeline": timeline,

        "limitations": [
            "Static analysis does not execute the submitted file.",
            "Imported functions indicate potential capabilities, "
            "not confirmed execution.",
            "Extracted strings and indicators are not proof "
            "of malicious activity.",
            "YARA matches must be interpreted in context.",
            "Correlation findings represent inferred relationships, "
            "not confirmed behaviour.",
            "A lack of detected indicators does not establish "
            "that a file is safe or benign.",
            "Risk assessments depend on the available analyzers "
            "and detection rules."
        ]
    }


def save_report_json(report: dict, output_path: str) -> str:

    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    with path.open("w", encoding="utf-8") as file:
        json.dump(report, file, indent=4, ensure_ascii=False)

    return str(path.resolve())

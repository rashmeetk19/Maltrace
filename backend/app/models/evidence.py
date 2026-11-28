
from datetime import datetime, timezone
from uuid import uuid4


def create_evidence_record(
    evidence_type: str,
    value: str,
    source_analyzer: str,
    source_file: str,
    interpretation: str,
    extraction_confidence: float = 1.0,
    context: dict | None = None
) -> dict:

    if not 0.0 <= extraction_confidence <= 1.0:
        raise ValueError("Confidence must be between 0 and 1.")

    return {
        "evidence_id": str(uuid4()),
        "evidence_type": evidence_type,
        "value": value,
        "source_analyzer": source_analyzer,
        "source_file": source_file,
        "observation_type": "direct",
        "extraction_confidence": extraction_confidence,
        "interpretation": interpretation,
        "context": context or {},
        "observed_at": datetime.now(timezone.utc).isoformat()
    }

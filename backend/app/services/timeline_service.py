
from datetime import datetime


def build_investigation_timeline(
    evidence_records: list,
    correlations: list = None
) -> dict:

    timeline_events = []

    # Convert evidence records into timeline events
    for evidence in evidence_records:

        timestamp = evidence.get("observed_at")

        if not timestamp:
            continue

        try:
            parsed_time = datetime.fromisoformat(
                timestamp.replace("Z", "+00:00")
            )
        except (ValueError, TypeError):
            continue

        timeline_events.append({
            "event_id": evidence["evidence_id"],
            "event_type": "evidence_observed",
            "timestamp": timestamp,
            "evidence_type": evidence["evidence_type"],
            "value": evidence["value"],
            "source": evidence["source_analyzer"],
            "interpretation": evidence["interpretation"],
            "observation_type": "direct",
            "related_evidence_ids": [
                evidence["evidence_id"]
            ]
        })

    # Add correlation events using their supporting evidence
    evidence_by_id = {
        item["evidence_id"]: item
        for item in evidence_records
    }

    for correlation in correlations or []:

        supporting_ids = correlation.get("evidence_ids", [])

        supporting_records = [
            evidence_by_id[item_id]
            for item_id in supporting_ids
            if item_id in evidence_by_id
        ]

        if not supporting_records:
            continue

        timestamps = []

        for item in supporting_records:
            try:
                timestamps.append(
                    datetime.fromisoformat(
                        item["observed_at"].replace("Z", "+00:00")
                    )
                )
            except (ValueError, TypeError, AttributeError):
                continue

        if not timestamps:
            continue

        # Use the latest supporting evidence timestamp.
        # This is a timeline placement, not the time
        # when the inferred relationship was discovered.
        event_time = max(timestamps)

        timeline_events.append({
            "event_id": correlation["correlation_id"],
            "event_type": "correlation_inferred",
            "timestamp": event_time.isoformat(),
            "rule_id": correlation["rule_id"],
            "explanation": correlation["explanation"],
            "observation_type": "inferred",
            "related_evidence_ids": supporting_ids,
            "execution_confirmed": False
        })

    # Sort chronologically
    timeline_events.sort(
        key=lambda event: datetime.fromisoformat(
            event["timestamp"].replace("Z", "+00:00")
        )
    )

    return {
        "timeline_type": "analysis_timeline",
        "total_events": len(timeline_events),
        "events": timeline_events
    }

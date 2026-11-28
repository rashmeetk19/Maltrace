
def assess_file_risk(
    analysis: dict,
    evidence_records: list,
    correlations: list
) -> dict:
    """
    Produce a conservative, explainable static-analysis assessment.

    This service does not execute files and does not claim
    that static observations prove malicious behaviour.
    """

    findings = []
    evidence_by_id = {
        item.get("evidence_id"): item
        for item in evidence_records
        if item.get("evidence_id")
    }

    errors = analysis.get("errors", [])
    analyzers = analysis.get("analyzers", {})

    # 1. Check whether the analysis was sufficiently complete.
    if not analysis.get("file_information"):
        return {
            "verdict": "INCONCLUSIVE",
            "risk_level": "unknown",
            "explanation": (
                "File information could not be established. "
                "A reliable assessment cannot be produced."
            ),
            "findings": [],
            "supporting_evidence_ids": [],
            "analysis_errors": errors
        }

    if errors:
        findings.append({
            "finding": "PARTIAL_ANALYSIS",
            "severity": "informational",
            "description": (
                "One or more analyzers encountered errors. "
                "The assessment may be incomplete."
            ),
            "supporting_evidence_ids": []
        })

    # 2. Check file validation.
    validation = analyzers.get("validation", {})
    validation_status = validation.get("validation_status")

    if validation_status != "match":
        findings.append({
            "finding": "FILE_VALIDATION_ISSUE",
            "severity": "review",
            "description": (
                "The file extension and detected file signature "
                "could not be confirmed as a match."
            ),
            "supporting_evidence_ids": []
        })

    # 3. Check meaningful indicator categories.
    indicator_result = analyzers.get("indicators", {})
    indicators = indicator_result.get("indicators", {})

    for category in ("windows_commands", "registry_paths"):
        values = indicators.get(category, [])

        if values:
            matching_ids = [
                item["evidence_id"]
                for item in evidence_records
                if item.get("evidence_type") == category
            ]

            findings.append({
                "finding": f"OBSERVED_{category.upper()}",
                "severity": "review",
                "description": (
                    f"{len(values)} {category.replace('_', ' ')} "
                    "were extracted. Their context requires investigation."
                ),
                "supporting_evidence_ids": matching_ids
            })

    # 4. Check inferred correlations.
    for correlation in correlations:
        rule_id = correlation.get("rule_id", "UNKNOWN_CORRELATION")

        findings.append({
            "finding": rule_id,
            "severity": "review",
            "description": correlation.get(
                "explanation",
                "A relationship between static observations was inferred."
            ),
            "supporting_evidence_ids": [
                evidence_id
                for evidence_id in correlation.get("evidence_ids", [])
                if evidence_id in evidence_by_id
            ],
            "relationship_type": correlation.get(
                "relationship_type", "inferred"
            ),
            "execution_confirmed": correlation.get(
                "execution_confirmed", False
            )
        })

    # 5. Do not treat current format-identification YARA rules
    # as malware detections.
    yara_result = analyzers.get("yara", {})
    matching_rules = yara_result.get("matching_rules", [])

    non_malware_yara_matches = [
        match.get("rule")
        for match in matching_rules
        if not match.get("metadata", {}).get("malicious_detection", False)
    ]

    if non_malware_yara_matches:
        findings.append({
            "finding": "NON_MALWARE_YARA_MATCH",
            "severity": "informational",
            "description": (
                "YARA rules matched, but the current matching rules "
                "are not explicitly classified as validated malware "
                "detection rules."
            ),
            "supporting_evidence_ids": [
                item["evidence_id"]
                for item in evidence_records
                if item.get("evidence_type") == "yara_match"
            ]
        })

    # 6. Determine the overall assessment.
    review_findings = [
        finding for finding in findings
        if finding["severity"] == "review"
    ]

    if errors and not analyzers:
        verdict = "INCONCLUSIVE"
        risk_level = "unknown"
        explanation = (
            "Analysis could not be completed sufficiently "
            "to assess the file."
        )

    elif review_findings:
        verdict = "NEEDS_REVIEW"
        risk_level = "review"
        explanation = (
            "Potentially concerning observations were identified. "
            "They require further investigation and do not prove "
            "malicious behaviour."
        )

    elif errors:
        verdict = "INCONCLUSIVE"
        risk_level = "unknown"
        explanation = (
            "Some analysis components failed. No reliable overall "
            "conclusion can be drawn."
        )

    else:
        verdict = "NO_THREAT_DETECTED"
        risk_level = "no_known_indicators"
        explanation = (
            "The current static checks did not identify meaningful "
            "suspicious findings. This does not establish that "
            "the file is safe or benign."
        )

    supporting_ids = sorted({
        evidence_id
        for finding in findings
        for evidence_id in finding["supporting_evidence_ids"]
    })

    return {
        "verdict": verdict,
        "risk_level": risk_level,
        "explanation": explanation,
        "findings": findings,
        "supporting_evidence_ids": supporting_ids,
        "analysis_errors": errors,
        "execution_performed": False
    }


def correlate_evidence(evidence_records: list) -> list:
    correlations = []

    # Separate evidence by category
    commands = [
        item for item in evidence_records
        if item["evidence_type"] == "windows_commands"
    ]

    registry_paths = [
        item for item in evidence_records
        if item["evidence_type"] == "registry_paths"
    ]

    urls = [
        item for item in evidence_records
        if item["evidence_type"] == "urls"
    ]

    imports = [
        item for item in evidence_records
        if item["evidence_type"] == "imported_function"
    ]

    def add_correlation(rule_id, evidence_a, evidence_b, explanation):
        correlations.append({
            "correlation_id": (
                f"{rule_id}:{evidence_a['evidence_id']}:"
                f"{evidence_b['evidence_id']}"
            ),
            "rule_id": rule_id,
            "evidence_ids": [
                evidence_a["evidence_id"],
                evidence_b["evidence_id"]
            ],
            "relationship_type": "inferred",
            "basis": "Static co-occurrence within the same file",
            "explanation": explanation,
            "confidence": "low",
            "execution_confirmed": False
        })

    # Rule 1: Windows command + process creation API
    process_apis = {
        "createprocessa",
        "createprocessw",
        "shellexecutea",
        "shellexecutew",
        "winexec"
    }

    for command in commands:
        for imported in imports:
            if imported["value"].casefold() in process_apis:
                add_correlation(
                    "MALTRACE_PROCESS_CREATION",
                    command,
                    imported,
                    "A Windows command string and a process-related "
                    "API import were found in the same file."
                )

    # Rule 2: Registry path + registry API
    registry_apis = {
        "regopenkeyexa",
        "regopenkeyexw",
        "regcreatekeyexa",
        "regcreatekeyexw",
        "regsetvalueexa",
        "regsetvalueexw",
        "regqueryvalueexa",
        "regqueryvalueexw"
    }

    for registry in registry_paths:
        for imported in imports:
            if imported["value"].casefold() in registry_apis:
                add_correlation(
                    "MALTRACE_REGISTRY_INTERACTION",
                    registry,
                    imported,
                    "A registry path string and a registry-related "
                    "API import were found in the same file."
                )

    # Rule 3: URL + network-related API
    network_apis = {
        "internetopena",
        "internetopenw",
        "internetconnecta",
        "internetconnectw",
        "internetopenurla",
        "internetopenurlw",
        "winhttpopen",
        "winhttpconnect",
        "winhttpopenrequest",
        "wsastartup",
        "connect",
        "send",
        "recv"
    }

    for url in urls:
        for imported in imports:
            if imported["value"].casefold() in network_apis:
                add_correlation(
                    "MALTRACE_NETWORK_INDICATOR",
                    url,
                    imported,
                    "A URL string and a network-related API import "
                    "were found in the same file."
                )

    return correlations

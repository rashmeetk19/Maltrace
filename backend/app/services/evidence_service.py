
from app.models.evidence import create_evidence_record


def build_evidence_records(report: dict) -> list:
    evidence_records = []

    filename = report.get("filename", "unknown")
    analyzers = report.get("analyzers", {})

    def add_evidence(
        evidence_type,
        value,
        source,
        interpretation,
        context=None
    ):
        evidence_records.append(
            create_evidence_record(
                evidence_type=evidence_type,
                value=str(value),
                source_analyzer=source,
                source_file=filename,
                interpretation=interpretation,
                context=context or {}
            )
        )

    # 1. Indicators
    indicator_result = analyzers.get("indicators", {})
    indicators = indicator_result.get("indicators", {})

    for category, values in indicators.items():
        for value in values:
            add_evidence(
                category,
                value,
                "indicator_analyzer",
                f"Potential {category.replace('_', ' ')} "
                "extracted from the file. Requires investigation."
            )

    # 2. YARA matches
    yara_result = analyzers.get("yara", {})

    for match in yara_result.get("matching_rules", []):
        add_evidence(
            "yara_match",
            match.get("rule", "unknown_rule"),
            "yara_analyzer",
            "File matched a YARA rule. This alone does not "
            "prove malicious activity.",
            context={"rule_metadata": match.get("metadata", {})}
        )

    # 3. PE imported functions
    pe_result = analyzers.get("pe", {})
    imports = pe_result.get("imports", [])

    if isinstance(imports, dict):
        for dll, functions in imports.items():
            if isinstance(functions, list):
                for function in functions:
                    add_evidence(
                        "imported_function",
                        function,
                        "pe_analyzer",
                        "Imported function indicates a potential "
                        "capability, not confirmed execution.",
                        context={"dll": dll}
                    )

    elif isinstance(imports, list):
        for item in imports:
            if not isinstance(item, dict):
                continue

            dll = item.get("dll", "unknown DLL")

            for function in item.get("functions", []):
                add_evidence(
                    "imported_function",
                    function,
                    "pe_analyzer",
                    "Imported function indicates a potential "
                    "capability, not confirmed execution.",
                    context={"dll": dll}
                )

    return evidence_records

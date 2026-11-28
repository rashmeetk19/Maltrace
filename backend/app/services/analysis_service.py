
from datetime import datetime, timezone

from app.analyzers.file_analyzer import analyze_file
from app.analyzers.file_validation import validate_file
from app.analyzers.signature_analyzer import identify_file_signature
from app.analyzers.pe_analyzer import analyze_pe
from app.analyzers.strings_analyzer import extract_strings
from app.analyzers.indicator_analyzer import extract_indicators
from app.analyzers.yara_analyzer import analyze_yara


def run_static_analysis(file_path: str) -> dict:
    """
    Runs all MALTRACE static analyzers on one file.
    Does not execute the submitted file.
    """

    result = {
        "platform": "MALTRACE",
        "analysis_type": "static",
        "execution_performed": False,
        "analysis_timestamp": datetime.now(timezone.utc).isoformat(),
        "filename": None,
        "analyzers": {},
        "errors": []
    }

    # 1. File metadata and hashes
    try:
        file_result = analyze_file(file_path)
        result["filename"] = file_result["filename"]
        result["file_information"] = file_result
    except Exception as error:
        result["errors"].append({
            "analyzer": "file_analyzer",
            "error": str(error)
        })
        return result

    # 2. File signature
    try:
        result["analyzers"]["signature"] = (
            identify_file_signature(file_path)
        )
    except Exception as error:
        result["errors"].append({
            "analyzer": "signature_analyzer",
            "error": str(error)
        })

    # 3. File validation
    try:
        result["analyzers"]["validation"] = validate_file(file_path)
    except Exception as error:
        result["errors"].append({
            "analyzer": "file_validation",
            "error": str(error)
        })

    # 4. PE analysis
    try:
        result["analyzers"]["pe"] = analyze_pe(file_path)
    except Exception as error:
        result["errors"].append({
            "analyzer": "pe_analyzer",
            "error": str(error)
        })

    # 5. String extraction
    try:
        result["analyzers"]["strings"] = extract_strings(file_path)
    except Exception as error:
        result["errors"].append({
            "analyzer": "strings_analyzer",
            "error": str(error)
        })

    # 6. Indicator extraction
    try:
        result["analyzers"]["indicators"] = (
            extract_indicators(file_path)
        )
    except Exception as error:
        result["errors"].append({
            "analyzer": "indicator_analyzer",
            "error": str(error)
        })

    # 7. YARA analysis
    try:
        result["analyzers"]["yara"] = analyze_yara(file_path)
    except Exception as error:
        result["errors"].append({
            "analyzer": "yara_analyzer",
            "error": str(error)
        })

    return result

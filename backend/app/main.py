
from fastapi import FastAPI, UploadFile, File, HTTPException
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4

from app.analyzers.file_validation import validate_file

from app.services.analysis_service import run_static_analysis
from app.services.evidence_service import build_evidence_records
from app.services.correlation_service import correlate_evidence
from app.services.timeline_service import build_investigation_timeline
from app.services.risk_assessment_service import assess_file_risk

from app.services.report_service import (
    generate_investigation_report,
    save_report_json
)

from app.services.html_report_service import generate_html_report


app = FastAPI(
    title="MALTRACE API",
    description="Evidence-driven Malware Analysis and Investigation Platform",
    version="1.1.0"
)

MAX_FILE_SIZE = 25 * 1024 * 1024  # 25 MB


@app.get("/")
def home():
    return {
        "message": "Welcome to MALTRACE",
        "status": "running",
        "version": "1.1.0"
    }


@app.get("/health")
def health_check():
    return {
        "status": "ok",
        "service": "MALTRACE API",
        "version": "1.1.0"
    }


@app.post("/analyze")
async def analyze_uploaded_file(file: UploadFile = File(...)):

    if not file.filename:
        raise HTTPException(
            status_code=400,
            detail="Filename is missing."
        )

    # Sanitize uploaded filename.
    original_name = file.filename.replace("\\", "/").split("/")[-1]

    if original_name in ("", ".", ".."):
        raise HTTPException(
            status_code=400,
            detail="Invalid filename."
        )

    file_id = str(uuid4())

    try:
        with TemporaryDirectory(prefix="maltrace_") as temp_dir:

            temp_path = Path(temp_dir) / original_name
            total_size = 0

            # Save uploaded file in chunks.
            with temp_path.open("wb") as destination:

                while True:
                    chunk = await file.read(1024 * 1024)

                    if not chunk:
                        break

                    total_size += len(chunk)

                    if total_size > MAX_FILE_SIZE:
                        raise HTTPException(
                            status_code=413,
                            detail="File exceeds the 25 MB upload limit."
                        )

                    destination.write(chunk)

            # Reject empty files.
            if total_size == 0:
                raise HTTPException(
                    status_code=400,
                    detail="Uploaded file is empty."
                )

            # Validate file signature and extension.
            validation = validate_file(str(temp_path))

            if validation["validation_status"] != "match":
                raise HTTPException(
                    status_code=415,
                    detail={
                        "message": "File signature validation failed.",
                        "validation": validation
                    }
                )

            # Run static analysis.
            analysis = run_static_analysis(str(temp_path))

            if not analysis:
                raise HTTPException(
                    status_code=422,
                    detail="Static analysis could not process this file."
                )

            # Restore original uploaded filename.
            analysis["filename"] = original_name

            # Build evidence records.
            evidence = build_evidence_records(analysis)

            # Correlate evidence.
            correlations = correlate_evidence(evidence)

            # Build investigation timeline.
            timeline = build_investigation_timeline(
                evidence,
                correlations
            )

            # Assess file risk using available findings.
            risk_assessment = assess_file_risk(
                analysis,
                evidence,
                correlations
            )

            # Generate investigation report.
            report = generate_investigation_report(
                analysis,
                evidence,
                correlations,
                timeline,
                risk_assessment
            )

            # Save reports with unique identifiers.
            reports_dir = Path("reports")
            reports_dir.mkdir(parents=True, exist_ok=True)

            json_path = reports_dir / f"{file_id}.json"
            html_path = reports_dir / f"{file_id}.html"

            save_report_json(report, str(json_path))

            generate_html_report(
                report,
                str(html_path)
            )

            return {
                "status": "success",
                "message": "MALTRACE analysis completed.",
                "file": original_name,
                "file_size": total_size,
                "analysis_type": "static",
                "execution_performed": False,
                "validation": validation,
                "risk_assessment": risk_assessment,
                "evidence_count": len(evidence),
                "correlation_count": len(correlations),
                "timeline_event_count": timeline.get(
                    "total_events",
                    len(timeline.get("events", []))
                ),
                "reports": {
                    "json": str(json_path),
                    "html": str(html_path)
                },
                "investigation_report": report
            }

    except HTTPException:
        raise

    except Exception:
        raise HTTPException(
            status_code=500,
            detail="An internal error occurred during MALTRACE analysis."
        )

    finally:
        await file.close()

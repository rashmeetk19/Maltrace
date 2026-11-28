
from fastapi import FastAPI, UploadFile, File, HTTPException
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4

from app.services.analysis_service import run_static_analysis
from app.services.evidence_service import build_evidence_records
from app.services.correlation_service import correlate_evidence
from app.services.timeline_service import build_investigation_timeline
from app.services.report_service import generate_investigation_report, save_report_json
from app.services.html_report_service import generate_html_report


app = FastAPI(
    title="MALTRACE API",
    description="Evidence-driven Malware Analysis and Investigation Platform",
    version="1.0.0"
)

MAX_FILE_SIZE = 25 * 1024 * 1024  # 25 MB


@app.get("/")
def home():
    return {
        "message": "Welcome to MALTRACE",
        "status": "running",
        "version": "1.0.0"
    }


@app.get("/health")
def health_check():
    return {
        "status": "ok",
        "service": "MALTRACE API"
    }


@app.post("/analyze")
async def analyze_uploaded_file(file: UploadFile = File(...)):

    if not file.filename:
        raise HTTPException(status_code=400, detail="Filename is missing.")

    # Remove any directory information from the supplied filename.
    original_name = file.filename.replace("\\", "/").split("/")[-1]

    if original_name in ("", ".", ".."):
        raise HTTPException(status_code=400, detail="Invalid filename.")

    file_id = str(uuid4())

    try:
        with TemporaryDirectory(prefix="maltrace_") as temp_dir:

            temp_path = Path(temp_dir) / original_name
            total_size = 0

            # Save the upload in chunks and enforce the size limit.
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

            if total_size == 0:
                raise HTTPException(
                    status_code=400,
                    detail="Uploaded file is empty."
                )

            # Run the existing static-analysis pipeline.
            analysis = run_static_analysis(str(temp_path))

            if not analysis:
                raise HTTPException(
                    status_code=422,
                    detail="Static analysis could not process this file."
                )

            # Restore the original uploaded filename in the analysis metadata.
            analysis["filename"] = original_name

            evidence = build_evidence_records(analysis)
            correlations = correlate_evidence(evidence)
            timeline = build_investigation_timeline(
                evidence,
                correlations
            )

            report = generate_investigation_report(
                analysis,
                evidence,
                correlations,
                timeline
            )

            # Store reports using unique filenames.
            reports_dir = Path("reports")
            reports_dir.mkdir(parents=True, exist_ok=True)

            json_path = reports_dir / f"{file_id}.json"
            html_path = reports_dir / f"{file_id}.html"

            save_report_json(report, str(json_path))
            generate_html_report(report, str(html_path))

            return {
                "status": "success",
                "message": "MALTRACE analysis completed.",
                "file": original_name,
                "file_size": total_size,
                "analysis_type": "static",
                "execution_performed": False,
                "evidence_count": len(evidence),
                "correlation_count": len(correlations),
                "timeline_event_count": len(timeline),
                "reports": {
                    "json": str(json_path),
                    "html": str(html_path)
                },
                "investigation_report": report
            }

    except HTTPException:
        raise

    except Exception as error:
        raise HTTPException(
            status_code=500,
            detail=f"Analysis failed: {str(error)}"
        )

    finally:
        await file.close()


from pathlib import Path
import html


def generate_html_report(report: dict, output_path: str) -> str:

    metadata = report["report_metadata"]
    file_info = report["file_identification"]
    summary = report["analysis_summary"]

    evidence = report["evidence"]["records"]
    correlations = report["correlations"]["records"]
    timeline = report["investigation_timeline"]["events"]

    def safe(value):
        return html.escape(str(value if value is not None else ""))

    evidence_rows = ""

    for item in evidence:
        evidence_rows += f"""
        <tr>
            <td>{safe(item.get("evidence_type"))}</td>
            <td>{safe(item.get("value"))}</td>
            <td>{safe(item.get("source_analyzer"))}</td>
            <td>{safe(item.get("evidence_id"))}</td>
        </tr>
        """

    correlation_rows = ""

    for item in correlations:
        correlation_rows += f"""
        <tr>
            <td>{safe(item.get("rule_id"))}</td>
            <td>{safe(item.get("explanation"))}</td>
            <td>{safe(item.get("confidence"))}</td>
        </tr>
        """

    timeline_rows = ""

    for item in timeline:
        timeline_rows += f"""
        <tr>
            <td>{safe(item.get("timestamp"))}</td>
            <td>{safe(item.get("event_type"))}</td>
            <td>{safe(item.get("value", item.get("rule_id", "")))}</td>
            <td>{safe(item.get("source", "MALTRACE"))}</td>
        </tr>
        """

    limitations = "".join(
        f"<li>{safe(item)}</li>"
        for item in report.get("limitations", [])
    )

    document = f"""
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">

<title>MALTRACE Investigation Report</title>

<style>
body {{
    font-family: Arial, sans-serif;
    background: #f4f7f5;
    color: #20352e;
    margin: 0;
    padding: 35px;
}}

.container {{
    max-width: 1150px;
    margin: auto;
}}

header {{
    background: #183b32;
    color: white;
    padding: 30px;
    border-radius: 12px;
}}

h1 {{ margin-bottom: 5px; }}

h2 {{
    color: #183b32;
    border-bottom: 2px solid #dce8e0;
    padding-bottom: 10px;
}}

.card {{
    background: white;
    padding: 22px;
    margin-top: 22px;
    border-radius: 10px;
    border: 1px solid #dce8e0;
}}

.grid {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
    gap: 15px;
}}

.stat {{
    background: #edf4ef;
    padding: 18px;
    border-radius: 8px;
}}

.stat strong {{
    display: block;
    font-size: 26px;
    margin-top: 8px;
}}

.hash {{
    overflow-wrap: anywhere;
    font-family: monospace;
}}

table {{
    width: 100%;
    border-collapse: collapse;
    font-size: 13px;
}}

th, td {{
    text-align: left;
    padding: 12px;
    border-bottom: 1px solid #e5ebe7;
    overflow-wrap: anywhere;
}}

th {{
    background: #edf4ef;
}}

.table-wrapper {{
    overflow-x: auto;
}}

footer {{
    margin-top: 30px;
    color: #687b72;
    font-size: 12px;
}}

@media print {{
    body {{ background: white; padding: 10px; }}
    .card {{ break-inside: avoid; }}
}}
</style>
</head>

<body>
<div class="container">

<header>
    <h1>MALTRACE</h1>
    <p>Evidence-driven Malware Analysis & Investigation</p>
    <p>Static Investigation Report</p>
    <small>Generated: {safe(metadata.get("generated_at"))}</small>
</header>

<section class="card">
    <h2>Executive Summary</h2>

    <div class="grid">
        <div class="stat">
            Evidence Records
            <strong>{len(evidence)}</strong>
        </div>

        <div class="stat">
            Correlations
            <strong>{len(correlations)}</strong>
        </div>

        <div class="stat">
            Timeline Events
            <strong>{len(timeline)}</strong>
        </div>

        <div class="stat">
            Analyzer Errors
            <strong>{len(summary.get("analyzer_errors", []))}</strong>
        </div>
    </div>

    <p>
        This report documents static-analysis findings.
        It does not establish a definitive malware verdict.
    </p>
</section>

<section class="card">
    <h2>File Identification</h2>

    <p><b>Filename:</b> {safe(file_info.get("filename"))}</p>
    <p><b>File Size:</b> {safe(file_info.get("file_size"))} bytes</p>
    <p><b>Extension:</b> {safe(file_info.get("extension"))}</p>
    <p><b>MD5:</b> <span class="hash">{safe(file_info.get("md5"))}</span></p>
    <p><b>SHA-256:</b> <span class="hash">{safe(file_info.get("sha256"))}</span></p>
</section>

<section class="card">
    <h2>Analysis Summary</h2>

    <p>Analysis type: {safe(summary.get("analysis_type"))}</p>
    <p>Execution performed: {safe(summary.get("execution_performed"))}</p>
    <p>Successful analyzers: {safe(summary.get("successful_analyzers"))}</p>
</section>

<section class="card">
    <h2>Evidence Register</h2>

    <div class="table-wrapper">
    <table>
        <tr>
            <th>Type</th>
            <th>Finding</th>
            <th>Source</th>
            <th>Evidence ID</th>
        </tr>
        {evidence_rows}
    </table>
    </div>
</section>

<section class="card">
    <h2>Correlation Findings</h2>

    <div class="table-wrapper">
    <table>
        <tr>
            <th>Rule</th>
            <th>Explanation</th>
            <th>Confidence</th>
        </tr>
        {correlation_rows}
    </table>
    </div>

    {"" if correlations else "<p>No correlation rules matched.</p>"}
</section>

<section class="card">
    <h2>Investigation Timeline</h2>

    <div class="table-wrapper">
    <table>
        <tr>
            <th>Timestamp</th>
            <th>Event</th>
            <th>Finding</th>
            <th>Source</th>
        </tr>
        {timeline_rows}
    </table>
    </div>
</section>

<section class="card">
    <h2>Limitations and Analyst Notes</h2>
    <ul>{limitations}</ul>
</section>

<footer>
    MALTRACE | Report Version {safe(metadata.get("report_version"))}
    <br>
    This report is generated automatically. Findings require analyst interpretation.
</footer>

</div>
</body>
</html>
"""

    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(document, encoding="utf-8")

    return str(path.resolve())

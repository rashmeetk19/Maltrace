# MALTRACE
### Evidence-Driven Malware Analysis & Investigation Platform

**Analyze. Correlate. Investigate.**

MALTRACE is a Python-based malware analysis and digital investigation platform designed to examine suspicious files, extract forensic indicators, identify potentially malicious characteristics, correlate evidence, and generate structured investigation reports.

Rather than relying on a single detection mechanism, MALTRACE follows a multi-layer analysis approach that combines file inspection, executable analysis, string extraction, indicator identification, YARA-based detection, evidence correlation, and timeline generation.

The objective is simple: turn suspicious files into structured, interpretable, and evidence-backed investigation results.

---

## Overview

Malware analysis is not simply about determining whether a file is malicious or legitimate. Effective investigation requires understanding what makes a file suspicious, identifying relevant indicators, connecting related findings, and preserving evidence for further examination.

MALTRACE addresses this through a modular analysis architecture that separates individual analyzers from evidence processing, correlation, timeline construction, and report generation.

Every finding contributes to an investigation record, helping analysts understand not just the outcome of an analysis, but also the evidence behind it.

## Key Features

### 1. File Metadata & Hash Analysis
- Extract file metadata.
- Calculate cryptographic file hashes.
- Identify basic file characteristics.
- Maintain file identification information for investigations.

### 2. Portable Executable (PE) Analysis
- Inspect Windows PE files.
- Extract executable structure information.
- Examine PE headers and relevant structural characteristics.
- Identify suspicious executable characteristics.

### 3. String Extraction
- Extract readable strings from suspicious files.
- Identify potentially relevant commands, paths, and references.
- Provide additional context for investigation.

### 4. Indicator Extraction
Extract potentially useful indicators, including:
- IPv4 addresses.
- URLs.
- Network-related references.
- Other identifiable artifacts supported by the analyzer.

### 5. YARA-Based Detection
- Scan files using YARA rules.
- Identify rule matches.
- Associate matched rules with investigation findings.
- Support custom detection rules.

### 6. Evidence Management
- Collect findings from individual analyzers.
- Maintain structured evidence records.
- Preserve analysis results for correlation and reporting.

### 7. Evidence Correlation
MALTRACE includes a rule-based correlation engine designed to identify relationships between different investigation findings.

Implemented correlation rule categories include:
- `MALTRACE_PROCESS_CREATION`
- `MALTRACE_REGISTRY_INTERACTION`
- `MALTRACE_NETWORK_INDICATOR`

Correlation helps move beyond isolated findings and provides a more meaningful investigation context.

### 8. Investigation Timeline
- Organize collected evidence into a timeline.
- Provide chronological context for investigation records.
- Support analysis of relationships between findings.

### 9. Automated Investigation Reports
Generate structured investigation reports containing analysis results, evidence, and relevant findings.

Supported reporting includes:
- JSON investigation reports.
- HTML investigation reports.
- Evidence summaries.
- Correlation results.
- Timeline information.

---

## Architecture

MALTRACE follows a modular architecture:

```text
                 MALTRACE
                     |
             Analysis Service
                     |
        +------------+------------+
        |            |            |
   File Analyzer  PE Analyzer  Strings
        |            |            |
   Indicators     YARA Engine     |
        |            |            |
        +------------+------------+
                     |
              Evidence Service
                     |
            Correlation Engine
                     |
              Timeline Service
                     |
             Report Generation
                     |
             +-------+-------+
             |               |
          JSON Report     HTML Report
```

### Project Structure

```text
Maltrace/
│
├── backend/
│   ├── app/
│   │   ├── analyzers/
│   │   │   ├── file_analyzer.py
│   │   │   ├── pe_analyzer.py
│   │   │   ├── file_validation.py
│   │   │   ├── strings_analyzer.py
│   │   │   └── ...
│   │   │
│   │   ├── services/
│   │   │   ├── analysis_service.py
│   │   │   ├── correlation_service.py
│   │   │   ├── evidence_service.py
│   │   │   ├── timeline_service.py
│   │   │   ├── report_service.py
│   │   │   └── html_report_service.py
│   │   │
│   │   └── main.py
│   │
│   ├── tests/
│   ├── requirements.txt
│   └── README.md
│
└── ...
```

*The tree represents the known architecture; additional files and modules may exist in the repository.*

## Technology Stack

| Component | Technology |
|---|---|
| Programming Language | Python |
| API Framework | FastAPI |
| Executable Analysis | pefile |
| Signature Detection | YARA |
| Evidence Processing | Python |
| Correlation Engine | Python |
| Timeline Generation | Python |
| Report Generation | JSON, HTML |

## Installation

### 1. Clone the repository

```bash
git clone <YOUR_REPOSITORY_URL>
cd Maltrace/backend
```

### 2. Create a virtual environment

```bash
python -m venv .venv
```

Activate it:

**Windows:**
```bash
.venv\Scripts\activate
```

**Linux/macOS:**
```bash
source .venv/bin/activate
```

### 3. Install dependencies

```bash
pip install -r requirements.txt
```

### 4. Start the API server

```bash
uvicorn app.main:app --reload
```

### 5. Access API documentation

```text
http://127.0.0.1:8000/docs
```

*Run commands from the directory containing the application package. Adjust the entry point if your repository uses a different module layout.*

---

## Testing

MALTRACE has been tested through individual analyzer tests and integrated investigation workflows.

Test coverage developed during the project includes:

- File validation.
- File metadata and hashing.
- PE analysis.
- Indicator extraction.
- YARA rule matching.
- Unified analysis.
- Evidence integration.
- Correlation rules.
- Timeline generation.
- JSON report generation.
- HTML report generation.

Example test commands:

```bash
pytest tests/test_indicators.py
pytest tests/test_yara.py
pytest tests/test_unified_analysis.py
pytest tests/test_evidence_integration.py
pytest tests/test_correlation_rules.py
pytest tests/test_timeline.py
pytest tests/test_report.py
pytest tests/test_html_report.py
```

### Development Validation

During development, MALTRACE successfully demonstrated:

- Six successful analy

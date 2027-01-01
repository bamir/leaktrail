"""Machine-readable report. The format is described in docs/JSON.md."""

import json
from dataclasses import asdict

from leaktrail import __version__
from leaktrail.scanner import ScanResult

FORMAT_VERSION = 1


def render(result: ScanResult) -> str:
    report = {
        "format_version": FORMAT_VERSION,
        "leaktrail_version": __version__,
        "scan": {
            **asdict(result.stats),
            "is_shallow": result.is_shallow,
            "context_complete": result.context_complete,
            "code_files": result.code_files,
            "code_complete": result.code_complete,
            "baseline_hidden": result.baseline_hidden,
            "dependencies": result.dependencies,
            "dependencies_unpinned": result.dependencies_unpinned,
            "dependencies_complete": result.dependencies_complete,
        },
        "findings": [asdict(finding) for finding in result.findings],
        "malicious_findings": [
            asdict(finding) for finding in result.malicious_findings
        ],
        "code_findings": [asdict(finding) for finding in result.code_findings],
        "dependency_findings": [
            asdict(finding) for finding in result.dependency_findings
        ],
    }
    # Escaping everything outside ASCII also stops text from the repository
    # from controlling the terminal. JSON leaves this one character alone.
    return json.dumps(report, indent=2, ensure_ascii=True).replace("\x7f", "\\u007f")

"""1.1.1 hardening: configuration errors, export neutralisation, version, protected-scope baseline."""
import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


def test_numeric_setting_error_names_the_variable(monkeypatch):
    from app import config
    monkeypatch.setenv("ASIVM_RAW_RETENTION_DAYS", "thirty")
    with pytest.raises(SystemExit) as exc:
        config.Settings()
    assert "ASIVM_RAW_RETENTION_DAYS" in str(exc.value)


def test_blank_numeric_setting_uses_default(monkeypatch):
    from app import config
    monkeypatch.setenv("ASIVM_RAW_RETENTION_DAYS", " ")
    monkeypatch.setenv("ASIVM_ANOMALY_THRESHOLD", "")
    s = config.Settings()
    assert s.raw_retention_days == 30 and s.anomaly_threshold is None


def test_csv_export_neutralises_formula_prefixes():
    import csv
    import io
    from app.services import report_csv
    values = ["=1+1", "+1", "-1", "@x", "\tcmd", "\rcmd"]
    rep = {"title": "t", "generated_at": "now", "scope": "s", "limitations": [], "columns": ["v"],
           "rows": [[v] for v in values] + [["plain"], [5]]}
    rows = list(csv.reader(io.StringIO(report_csv(rep), newline="")))
    body = [r[0] for r in rows[2:]]  # skip the title row and the column row
    assert body[:6] == ["'" + v for v in values]
    assert body[6:] == ["plain", "5"]


def test_version_is_single_sourced():
    from app import __version__
    from app.main import app
    assert app.version == __version__ == "1.1.1"


def test_protected_scope_matches_baseline():
    out = subprocess.run([sys.executable, "scripts/check_scope.py"], cwd=ROOT, capture_output=True, text=True)
    assert out.returncode == 0, out.stdout + out.stderr
    results = json.loads(out.stdout)
    assert len(results) == 15 and all(results.values())

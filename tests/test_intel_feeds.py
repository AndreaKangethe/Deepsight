import gzip

import pytest

from app.db import SessionLocal
from app.engines import intel
from app.engines import risk
from app.jobs import execute
from app.main import init_db
from app.models import BackgroundJob, Setting, Vulnerability


def test_epss_csv_import_is_catalog_scoped_and_keeps_source_date():
    init_db()
    with SessionLocal() as db:
        db.add(Vulnerability(cve_id="CVE-2024-11111", source="nvd"))
        db.commit()
        result = intel.import_epss_csv(
            db,
            "#date: 2026-12-01\ncve,epss,percentile\n"
            "CVE-2024-11111,0.875,0.99\nCVE-2024-22222,0.1,0.5\n",
        )
        value = db.get(Setting, "epss:CVE-2024-11111").value
        assert result["imported"] == 1
        assert value == {"cve": "CVE-2024-11111", "epss": 0.875, "percentile": 0.99,
                         "date": "2026-12-01", "source": "FIRST EPSS"}
        assert db.get(Setting, "epss:CVE-2024-22222") is None
        assert db.get(Setting, "epss_sync").value["date"] == "2026-12-01"


def test_epss_import_rejects_out_of_range_values():
    init_db()
    with SessionLocal() as db:
        db.add(Vulnerability(cve_id="CVE-2024-11112", source="nvd"))
        db.commit()
        with pytest.raises(ValueError, match="out of range"):
            intel.import_epss_csv(db, "cve,epss\nCVE-2024-11112,1.1\n")


def test_epss_sync_downloads_and_decompresses_feed(monkeypatch):
    init_db()
    payload = gzip.compress(b"cve,epss,percentile,date\nCVE-2024-11113,0.5,0.9,2026-12-01\n")

    class Response:
        headers = {"content-length": str(len(payload))}

        def __enter__(self):
            return self

        def __exit__(self, *_):
            return False

        def raise_for_status(self):
            return None

        def iter_raw(self):
            yield payload

    monkeypatch.setattr(intel.httpx, "stream", lambda *args, **kwargs: Response())
    with SessionLocal() as db:
        db.add(Vulnerability(cve_id="CVE-2024-11113", source="nvd"))
        db.commit()
        result = intel.sync_epss(db)
        assert result["imported"] == 1
        assert db.get(Setting, "epss:CVE-2024-11113").value["date"] == "2026-12-01"


def test_scheduled_epss_job_reassesses_risk_after_sync(monkeypatch):
    init_db()
    monkeypatch.setattr(intel, "sync_epss", lambda db, commit=True: {"imported": 1})
    monkeypatch.setattr(risk, "reassess_all", lambda db, force=False, commit=True: 1)
    with SessionLocal() as db:
        job = BackgroundJob(kind="epss", status="running", active_key="epss:0", attempts=1)
        db.add(job)
        db.flush()
        execute(db, job)
        assert job.status == "completed"
        assert job.result == {"imported": 1}

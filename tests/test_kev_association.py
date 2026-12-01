from datetime import datetime
from types import SimpleNamespace

from app.engines.intel import import_nvd_json
from app.engines.ml import KevAssociationModel
from app.main import init_db
from app.db import SessionLocal
from app.models import Vulnerability


def test_nvd_import_persists_model_features():
    init_db()
    payload = {"vulnerabilities": [{
        "cve": {
            "id": "CVE-2024-12345",
            "published": "2024-01-02T03:04:05.000",
            "lastModified": "2024-02-03T04:05:06.000",
            "descriptions": [{"lang": "en", "value": "Test vulnerability"}],
            "metrics": {"cvssMetricV31": [{"cvssData": {
                "baseScore": 8.1, "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
            }}]},
            "weaknesses": [{"description": [{"lang": "en", "value": "CWE-79"}]}],
            "configurations": [{"nodes": [{"cpeMatch": [{
                "criteria": "cpe:2.3:a:example_vendor:example_product:1.0:*:*:*:*:*:*:*"
            }]}]}],
        }
    }]}
    with SessionLocal() as db:
        assert import_nvd_json(db, payload)["updated"] == 1
        vulnerability = db.get(Vulnerability, "CVE-2024-12345")
        assert vulnerability.cvss_vector == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        assert vulnerability.cwe_ids == ["CWE-79"]
        assert vulnerability.vendor_names == ["example vendor"]
        assert vulnerability.published == datetime(2024, 1, 2, 3, 4, 5)
        assert vulnerability.nvd_modified == datetime(2024, 2, 3, 4, 5, 6)


def test_kev_association_model_evaluates_on_later_cves_and_explains_output():
    vulnerabilities = []
    for year in range(2010, 2022):
        for index in range(20):
            kev = index < 4
            vulnerabilities.append(SimpleNamespace(
                cve_id=f"CVE-{year}-{index + 1:05d}",
                published=datetime(year, 1, 1),
                source="nvd",
                enriched=True,
                kev=kev,
                cvss=7.5,
                cwe_ids=["CWE-79" if kev else "CWE-200"],
                vendor_names=["apache" if kev else "other"],
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            ))
    model = KevAssociationModel()
    metrics = model.train(vulnerabilities)

    assert metrics["status"] == "candidate"
    assert metrics["time_split_cutoff"] >= "2019-"
    assert metrics["holdout_kev_count"] == 8
    assert metrics["holdout_roc_auc"] > metrics["cvss_only_baseline_roc_auc"]
    assert metrics["eligible_for_shadow_review"] is True

    prediction = model.predict(vulnerabilities[0])
    assert prediction["available"] is True
    assert prediction["raw_score"] > 0.5
    assert prediction["used_in_risk_score"] is False
    assert prediction["explanations"]


def test_kev_association_model_reports_insufficient_data_without_training():
    model = KevAssociationModel()
    metrics = model.train([])
    assert metrics["status"] == "not_ready"
    assert model.predict({"cvss": 9.8})["available"] is False

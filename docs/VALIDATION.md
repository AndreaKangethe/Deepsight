# Validation — 19 November 2026

> Historical record for the 19 November interface revision. The current interface includes Coverage and Effectiveness pages; see [QA.md](QA.md) and [IMPLEMENTATION_STATUS.md](IMPLEMENTATION_STATUS.md) for current behavior and validation.

The application retains its normal Monitor, Analyze and Platform screens, with Effectiveness and Coverage removed. The added Learn section, tutorial dashboard, in-app manual and demonstration controls have been removed. New installations contain no asset data. Collection and file imports use the ordinary Integrations workflow. The manual and operator walkthrough are separate documents.

The normal release contains 82 tests. The full run passed 81 tests; one test still used the retired lab environment-variable name. After correcting that test, all 21 affected IoT, launcher and normal-interface checks passed. All 82 tests passed across these runs. Ruff, compilation and JavaScript syntax checks passed.

A fresh isolated Docker deployment began with zero assets and findings. The normal integration configuration, Test and Collect actions discovered four devices. An ordinary file import produced four combined profiles with owner, vendor, services and two source observations each. Overview, integration, system status, model and intelligence payloads contained no demonstration labels. No special controller, tutorial or manual endpoints are registered.

The separate walkthrough describes how to trigger the remaining features through ordinary source imports, model retraining, drift imports, analyst decisions, investigations, report exports and evidence-based verification. The longer feature rehearsal was not repeated for this interface correction. The earlier engine and report checks remain covered by the regression suite; the revised live check focused on normal scanning, importing and presentation metadata.

Prepared organization history and assessments are controlled fictional records. Live TCP reachability comes from isolated lab devices. The imported FIRST EPSS snapshot retains its actual measurement date. The application preserves evidence confidence and model limitations.

## Re-run on 28 November 2026 (version 1.1.1)
The full suite now has 87 tests and passes; Ruff, compilation, the JavaScript syntax check and the protected-scope check (15 of 15) also pass. The live Docker deployment check above was not repeated; see [QA.md](QA.md) section 0 for exactly what was and was not re-run.

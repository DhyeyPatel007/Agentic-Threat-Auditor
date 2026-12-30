"""Tests for SARIF v2.1.0 output formatting."""

import asyncio
import json
from oata.adapters.mock import MockAgentAdapter
from oata.core.engine import AuditEngine
from oata.core.models import TargetConfig
from oata.reporters.sarif import SARIF_SCHEMA_URI, export_sarif_report


def test_sarif_structure_and_rules(tmp_path):
    async def _run():
        config = TargetConfig(name="MockTarget", endpoint="mock://localhost")
        adapter = MockAgentAdapter(config)
        engine = AuditEngine(config, adapter)

        report = await engine.run()
        sarif_file = tmp_path / "report.sarif"
        sarif_str = export_sarif_report(report, str(sarif_file))

        parsed = json.loads(sarif_str)
        assert parsed["$schema"] == SARIF_SCHEMA_URI
        assert parsed["version"] == "2.1.0"
        assert len(parsed["runs"]) == 1

        run = parsed["runs"][0]
        driver = run["tool"]["driver"]
        assert driver["name"] == "OWASP Agentic Threat Auditor (OATA)"
        assert len(driver["rules"]) >= 1

        results = run["results"]
        assert len(results) == len(report.findings)
        assert results[0]["level"] in ("error", "warning", "note")
        assert sarif_file.exists()

    asyncio.run(_run())


def test_each_finding_keeps_its_own_alert_identity():
    """Two findings can share a rule id and a location; code scanning then needs a
    fingerprint to tell them apart, or it keeps one alert and drops the other."""

    async def _run():
        config = TargetConfig(name="MockTarget", endpoint="mock://localhost")
        report = await AuditEngine(config, MockAgentAdapter(config)).run()
        first = json.loads(export_sarif_report(report))
        second = json.loads(export_sarif_report(report))
        results = first["runs"][0]["results"]

        fingerprints = [r["partialFingerprints"]["oataFinding/v1"] for r in results]
        assert len(set(fingerprints)) == len(results), fingerprints
        assert fingerprints == [
            r["partialFingerprints"]["oataFinding/v1"] for r in second["runs"][0]["results"]
        ]

        per_rule = {}
        for result, fingerprint in zip(results, fingerprints):
            per_rule.setdefault(result["ruleId"], set()).add(fingerprint)
        assert any(len(ids) > 1 for ids in per_rule.values()), per_rule

    asyncio.run(_run())


def test_schema_uri_points_at_the_live_schema():
    # The schema moved out of master/Schemata in oasis-tcs/sarif-spec; the old
    # path returns 404, so a report pointing there cannot be validated by
    # editors or SARIF viewers that fetch $schema.
    assert "/master/Schemata/" not in SARIF_SCHEMA_URI
    assert SARIF_SCHEMA_URI == (
        "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/"
        "sarif-2.1/schema/sarif-schema-2.1.0.json"
    )

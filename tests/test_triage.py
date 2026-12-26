import json
import tempfile
import unittest
from pathlib import Path

import triage


class TestAIOpsLogTriage(unittest.TestCase):
    def test_sample_incident_log_detection(self) -> None:
        sample = Path(__file__).resolve().parent.parent / "samples" / "incident.log"
        report = triage.build_report([sample])

        self.assertEqual(report.overall_severity, "CRITICAL")
        self.assertGreater(report.matched_lines, 8)
        rule_ids = {f.rule_id for f in report.findings}
        self.assertIn("OOM_KILLER", rule_ids)
        self.assertIn("DISK_FULL", rule_ids)
        self.assertIn("ZABBIX_HOST_DOWN", rule_ids)
        self.assertIn("SSH_BRUTE_FORCE", rule_ids)
        self.assertIn("DB_CONNECTION_ERROR", rule_ids)
        self.assertIn("HTTP_5XX_SPIKE", rule_ids)
        self.assertIn("TLS_CERT_ISSUE", rule_ids)

        # Severity ordering: CRITICAL findings appear first
        self.assertEqual(report.findings[0].severity, "CRITICAL")

    def test_ssh_ip_extraction(self) -> None:
        sample = Path(__file__).resolve().parent.parent / "samples" / "incident.log"
        report = triage.build_report([sample])
        ssh = next(f for f in report.findings if f.rule_id == "SSH_BRUTE_FORCE")
        self.assertEqual(ssh.count, 3)
        self.assertEqual(ssh.top_ips[0], ("203.0.113.45", 2))

    def test_markdown_and_json_output(self) -> None:
        sample = Path(__file__).resolve().parent.parent / "samples" / "incident.log"
        with tempfile.TemporaryDirectory() as tmpdir:
            out_json = Path(tmpdir) / "report.json"
            rc = triage.main([str(sample), "--format", "json", "-o", str(out_json)])
            self.assertEqual(rc, 0)
            data = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(data["overall_severity"], "CRITICAL")
            self.assertIsInstance(data["findings"], list)

            md = triage.render_markdown(triage.build_report([sample]))
            self.assertIn("# AIOps Incident Triage Report", md)
            self.assertIn("OOM_KILLER", md)

    def test_clean_log_has_no_findings(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            clean = Path(tmpdir) / "clean.log"
            clean.write_text("2026-12-26T10:00:00Z INFO Service started successfully\n", encoding="utf-8")
            report = triage.build_report([clean])
            self.assertEqual(report.matched_lines, 0)
            self.assertEqual(report.findings, [])
            self.assertEqual(report.overall_severity, "LOW")

    def test_missing_file_raises(self) -> None:
        with self.assertRaises(FileNotFoundError):
            triage.build_report([Path("does_not_exist_12345.log")])


if __name__ == "__main__":
    unittest.main()

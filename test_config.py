import unittest
import json
import subprocess
import sys
import tempfile
from pathlib import Path
from mcp_config import parse, inspect, merge


class ProfileTests(unittest.TestCase):
    def test_reference_and_bearer(self):
        ref = "$" + "{input:token}"
        cfg = {"servers":{"x":{"url":"https://example.org","headers":{"Authorization":"Bearer "+ref}}}}
        self.assertTrue(inspect(cfg,"servers")["findings"])
        cfg["inputs"] = [{"id":"token"}]
        self.assertFalse(inspect(cfg,"servers")["findings"])
        cfg["servers"]["x"]["headers"]["Authorization"] = "bearer " + ref
        self.assertFalse(inspect(cfg,"servers")["findings"])
        cfg["inputs"].append({"id":"token"})
        self.assertTrue(inspect(cfg,"servers")["findings"])

    def test_direct_secret_field_redacted(self):
        cfg = {"servers":{"x":{"url":"https://example.org","apiKey":"fake-direct-secret"}}}
        result = inspect(cfg,"servers")
        self.assertTrue(result["findings"])
        self.assertNotIn("fake-direct-secret",str(result))

    def test_argument_redaction(self):
        for args in [["--api-key=private-marker"], ["--token","private-marker"]]:
            cfg = {"servers":{"x":{"command":"tool","args":args}}}
            result = inspect(cfg,"servers")
            self.assertTrue(result["findings"])
            self.assertNotIn("private-marker",str(result))

    def test_nonfinite_number(self):
        self.assertRaises(ValueError,parse,'{"servers":{},"value":1e9999}')

    def test_mixed_transport(self):
        result = inspect(*parse('{"servers":{"x":{"url":"https://example.org","args":[]}}}'))
        self.assertTrue(result["findings"])

    def test_merge(self):
        a=parse('{"servers":{"one":{"command":"demo"}}}')
        b=parse('{"servers":{"two":{"url":"https://example.org"}}}')
        result=inspect(*merge([a,b]))
        self.assertEqual(len(result["servers"]),2)
        self.assertFalse(result["findings"])
        self.assertRaises(ValueError,merge,[a,a])

    def test_duplicates(self):
        self.assertRaises(ValueError,parse,'{"servers":{},"servers":{}}')

    def test_redaction(self):
        obj=parse('{"mcpServers":{"private":{"command":"example","env":{"API_KEY":"fake-secret"}}}}')
        result=inspect(*obj)
        self.assertTrue(result["findings"])
        self.assertNotIn("fake-secret",str(result))

    def test_http(self):
        self.assertTrue(inspect(*parse('{"servers":{"x":{"url":"http://example.org"}}}'))["findings"])

    def test_format(self):
        self.assertRaises(ValueError,merge,[parse('{"servers":{}}'),parse('{"mcpServers":{}}')])


class SummaryTests(unittest.TestCase):
    def run_cli(self, text, *options):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "profile.json"
            path.write_text(text, encoding="utf-8")
            return subprocess.run(
                [sys.executable, str(Path(__file__).with_name("mcp_config.py")),
                 str(path), *options], capture_output=True, text=True
            )

    def test_summary_clean_and_default_report(self):
        text = json.dumps({"servers": {
            "synthetic-name": {"command": "synthetic-command"},
            "remote": {"url": "https://example.org/synthetic-path"},
            "stream": {"type": "sse", "url": "https://example.org/events"},
        }})
        result = self.run_cli(text, "--summary")
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stderr, "")
        self.assertEqual(result.stdout.splitlines(), [
            "PASS entries=3 stdio=1 http=1 sse=1 unclassified=0 findings=0"
        ])
        default = self.run_cli(text)
        self.assertEqual(default.returncode, 0)
        self.assertEqual(len(json.loads(default.stdout)["servers"]), 3)

    def test_summary_findings_and_invalid_entries_do_not_leak(self):
        text = json.dumps({"mcpServers": {
            "synthetic-name": {"command": "synthetic-command",
                               "args": ["--token", "synthetic-secret"]},
            "synthetic-invalid": {"type": "synthetic-transport"},
        }})
        result = self.run_cli(text, "--summary")
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stderr, "")
        self.assertEqual(result.stdout.splitlines(), [
            "FAIL entries=2 stdio=1 http=0 sse=0 unclassified=1 findings=2"
        ])
        self.assertNotIn("synthetic-", result.stdout + result.stderr)

    def test_summary_malformed_input_keeps_usage_exit(self):
        result = self.run_cli('{"servers": {}, "servers": {}}', "--summary")
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, "")
        self.assertIn("Duplicate JSON property", result.stderr)

    def test_summary_failed_write_does_not_report_pass(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "merged.json"
            output.write_text("synthetic-existing", encoding="utf-8")
            result = self.run_cli('{"servers": {}}', "--summary", "--write-new", str(output))
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stdout, "")
            self.assertEqual(output.read_text(encoding="utf-8"), "synthetic-existing")

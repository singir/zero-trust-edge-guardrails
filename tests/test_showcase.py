import tempfile
import unittest
from pathlib import Path
import yaml

from src.guardrails import audit_file


class TestGuardrails(unittest.TestCase):
    def test_zero_trust_ingress_has_ingress_and_egress(self) -> None:
        docs = [d for d in yaml.safe_load_all(Path("deploy/zero-trust-ingress.yaml").read_text(encoding="utf-8")) if d]
        np = next(d for d in docs if d["kind"] == "NetworkPolicy")
        self.assertIn("Ingress", np["spec"]["policyTypes"])
        self.assertIn("Egress", np["spec"]["policyTypes"])
        self.assertTrue(np["spec"]["egress"])
        ports = {p["port"] for rule in np["spec"]["egress"] for p in rule.get("ports", [])}
        self.assertIn(53, ports)
        self.assertIn(443, ports)

    def test_clean_file_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fp = Path(tmp) / "clean.py"
            fp.write_bytes(b"print('hello')\n")
            self.assertEqual(audit_file(fp), [])

    def test_catches_crlf_bom_line_limit_and_token_url(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.py"
            bad.write_bytes(b"\xef\xbb\xbfurl = 'https://ghp_token123@github.com/org/repo.git'\r\n")
            errs = audit_file(bad)
            self.assertTrue(any("BOM" in e for e in errs))
            self.assertTrue(any("CRLF" in e for e in errs))
            self.assertTrue(any("Authenticated HTTPS URL" in e for e in errs))

            long_f = Path(tmp) / "long.py"
            long_f.write_bytes(b"x = 1\n" * 500)
            self.assertTrue(any("strictly under 500" in e for e in audit_file(long_f)))


if __name__ == "__main__":
    unittest.main()

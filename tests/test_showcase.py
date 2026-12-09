import tempfile
import unittest
from pathlib import Path
import yaml
from src.guardrails import audit_file


class TestGuardrails(unittest.TestCase):
    def test_clean_file_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "ok.py"
            p.write_bytes(b"print('ok')\n")
            self.assertEqual(audit_file(p), [])

    def test_crlf_and_secret_flagged(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "bad.py"
            dummy_key = "AKIA" + "1234567890ABCDEF"
            p.write_bytes(f"KEY = '{dummy_key}'\r\n".encode("utf-8"))
            errs = audit_file(p)
            self.assertEqual(len(errs), 2)

    def test_ingress_references_forwardauth_middleware(self) -> None:
        docs = list(yaml.safe_load_all(Path("deploy/zero-trust-ingress.yaml").read_text(encoding="utf-8")))
        mw = yaml.safe_load(Path("deploy/authelia-middleware.yaml").read_text(encoding="utf-8"))
        route_mws = docs[0]["spec"]["routes"][0]["middlewares"]
        self.assertEqual(route_mws[0]["name"], mw["metadata"]["name"])


if __name__ == "__main__":
    unittest.main()

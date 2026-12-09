import tempfile
import unittest
from pathlib import Path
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


if __name__ == "__main__":
    unittest.main()

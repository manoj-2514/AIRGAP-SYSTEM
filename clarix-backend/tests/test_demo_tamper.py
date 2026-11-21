import tempfile
import unittest
from pathlib import Path

from clarix.audit import AuditLog
from clarix.db import Database

PROJECT_ROOT = Path(__file__).resolve().parents[2]


class TamperDemoTests(unittest.TestCase):
    def test_demo_edits_and_verifies_only_a_temporary_copy(self):
        import importlib.util

        script = PROJECT_ROOT / "scripts" / "demo" / "tamper-demo.py"
        spec = importlib.util.spec_from_file_location("clarix_tamper_demo", script)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)

        with tempfile.TemporaryDirectory(prefix="clarix-tamper-test-") as temp_dir:
            source_path = Path(temp_dir) / "source.db"
            source = Database(source_path)
            audit = AuditLog(source)
            audit.append(user="tester", action="Original event", component="Test", risk="LOW",
                         decision="ALLOW", classification="PUBLIC", payload="fixture")
            self.assertEqual(module.verify_tampered_copy(source_path), 1)
            self.assertTrue(audit.verify()["ok"])
            self.assertEqual(source.one("SELECT action FROM audit_events WHERE seq=1")["action"], "Original event")
            source.close()


if __name__ == "__main__":
    unittest.main()

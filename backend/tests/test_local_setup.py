import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("local_setup", ROOT / "scripts/setup_local.py")
setup = importlib.util.module_from_spec(spec)
spec.loader.exec_module(setup)


class LocalSetupTests(unittest.TestCase):
    def test_demo_environment_has_matching_credentials_and_unique_secrets(self):
        with tempfile.TemporaryDirectory() as directory:
            paths = [Path(directory) / "one.env", Path(directory) / "two.env"]
            values = []
            for path in paths:
                setup.create_environment(path, demo=True)
                values.append(dict(line.split("=", 1) for line in path.read_text().splitlines() if line and not line.startswith("#")))
            self.assertNotIn(setup.DEMO_PASSWORD, paths[0].read_text())
            self.assertEqual(values[0]["DATABASE_URL"], f"postgresql://assessment:{values[0]['ASSESSMENT_DB_PASSWORD']}@database:5432/assessment")
            self.assertNotEqual(values[0]["AUTH_SESSION_SECRET"], values[1]["AUTH_SESSION_SECRET"])
            self.assertNotEqual(values[0]["LOCAL_ADMIN_PASSWORD_HASH"], values[1]["LOCAL_ADMIN_PASSWORD_HASH"])
            from app.local_auth import verify
            with patch.dict("os.environ", values[0]):
                self.assertTrue(verify(setup.DEMO_USERNAME, setup.DEMO_PASSWORD))
                self.assertFalse(verify(setup.DEMO_USERNAME, "incorrect"))
            with self.assertRaises(FileExistsError):
                setup.create_environment(paths[0], demo=True)
            self.assertEqual(values[0]["AUTH_SESSION_SECRET"], dict(line.split("=", 1) for line in paths[0].read_text().splitlines() if line and not line.startswith("#"))["AUTH_SESSION_SECRET"])

    def test_mismatched_custom_password_leaves_no_file(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "custom.env"
            with patch("builtins.input", return_value="classmate"), patch.object(setup.getpass, "getpass", side_effect=["long-enough-password", "different-password"]):
                with self.assertRaises(ValueError):
                    setup.create_environment(path)
            self.assertFalse(path.exists())

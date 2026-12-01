"""Unit tests for in-memory ZIP packaging and Netlify API auto-deployer."""

from __future__ import annotations

import io
import json
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import MagicMock, patch

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from auditor.deployer import DeployError, deploy_netlify_zip, zip_portal_in_memory
from auditor.scanners.common import safe_rmtree


class TestAutoDeployer(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="repo_doctor_deploy_test_"))
        (self.tmp / "data").mkdir(parents=True)
        (self.tmp / "index.html").write_text("<html>Portal</html>", encoding="utf-8")
        (self.tmp / "data" / "basoku.enc.json").write_text('{"alg":"AES-256-GCM"}', encoding="utf-8")

    def tearDown(self) -> None:
        safe_rmtree(self.tmp)

    def test_zip_portal_in_memory_contains_posix_paths(self) -> None:
        raw = zip_portal_in_memory(self.tmp)
        with zipfile.ZipFile(io.BytesIO(raw), "r") as zf:
            names = set(zf.namelist())
        self.assertIn("index.html", names)
        self.assertIn("data/basoku.enc.json", names)

    def test_deploy_netlify_zip_sends_zip_and_parses_live_url(self) -> None:
        fake_resp = MagicMock()
        fake_resp.__enter__.return_value = fake_resp
        fake_resp.read.return_value = json.dumps(
            {"id": "dep_123", "state": "ready", "ssl_url": "https://my-audit.netlify.app"}
        ).encode("utf-8")

        with patch("urllib.request.urlopen", return_value=fake_resp) as mock_open:
            res = deploy_netlify_zip(self.tmp, "https://my-audit.netlify.app/", "nfp_test_token")
            self.assertEqual(res["provider"], "netlify_api")
            self.assertEqual(res["url"], "https://my-audit.netlify.app")
            req = mock_open.call_args[0][0]
            self.assertEqual(req.full_url, "https://api.netlify.com/api/v1/sites/my-audit.netlify.app/deploys")
            self.assertEqual(req.headers["Authorization"], "Bearer nfp_test_token")
            self.assertEqual(req.headers["Content-type"], "application/zip")

    def test_deploy_netlify_missing_credentials_raises(self) -> None:
        with self.assertRaises(DeployError):
            deploy_netlify_zip(self.tmp, "", "")


if __name__ == "__main__":
    unittest.main()

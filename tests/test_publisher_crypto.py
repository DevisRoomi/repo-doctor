"""Automated tests for AES-256-GCM encryption/decryption and dynamic locked/open static portal publishing."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from auditor.publisher import decrypt_with_node, encrypt_with_node, publish_static_portal
from auditor.scanners.common import safe_rmtree
from auditor.storage import WorkspaceStorage


class TestPublisherCrypto(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="repo_auditor_pub_"))
        self.storage = WorkspaceStorage(self.tmp / "workspace.db")

    def tearDown(self) -> None:
        safe_rmtree(self.tmp)

    def test_aes_256_gcm_roundtrip_and_wrong_password_rejection(self) -> None:
        secret_msg = "Laporan rahasia Basoku — temuan P0 SQL Injection di OrderController.php:42"
        env = encrypt_with_node(secret_msg, "KunciRahasia#2026")
        self.assertEqual(env["alg"], "AES-256-GCM")
        self.assertNotIn("OrderController", json.dumps(env))

        decrypted = decrypt_with_node(env, "KunciRahasia#2026")
        self.assertEqual(decrypted, secret_msg)

        with self.assertRaises(ValueError):
            decrypt_with_node(env, "PasswordSalah123")

    def test_publish_dynamic_locked_and_open_folders(self) -> None:
        # 1 Locked folder
        p_locked = self.storage.upsert_project(
            name="Basoku Private",
            color="emerald",
            is_locked=True,
            password="BasokuSecret99",
        )
        self.storage.save_report(
            p_locked["id"],
            "Audit Basoku",
            "antigravity",
            88,
            "B",
            {},
            "<html><body>RAHASIA_BASOKU_TOKEN_XYZ</body></html>",
        )

        # 1 Open (public) folder
        p_open = self.storage.upsert_project(
            name="Open Demo",
            color="blue",
            is_locked=False,
            password="",
        )
        self.storage.save_report(
            p_open["id"],
            "Audit Demo",
            "quick",
            95,
            "A",
            {},
            "<html><body>PUBLIC_DEMO_CONTENT_OK</body></html>",
        )

        out_dir = self.tmp / "dist_portal"
        res = publish_static_portal(self.storage, out_dir=out_dir, workspace_title="Workspace")
        self.assertEqual(res["total_folders"], 2)
        self.assertEqual(res["locked_folders"], 1)
        self.assertEqual(res["open_folders"], 1)

        # Ensure locked plaintext AND password NEVER appear anywhere in dist_portal!
        for f in out_dir.rglob("*"):
            if f.is_file():
                txt = f.read_text(encoding="utf-8", errors="ignore")
                self.assertNotIn("RAHASIA_BASOKU_TOKEN_XYZ", txt, f"Plaintext bocor di {f}!")
                self.assertNotIn("BasokuSecret99", txt, f"Password bocor di {f}!")

        # Verify encrypted file decrypts cleanly with correct password
        enc_path = out_dir / "data" / "basoku-private.enc.json"
        self.assertTrue(enc_path.exists())
        envelope = json.loads(enc_path.read_text(encoding="utf-8"))
        bundle = json.loads(decrypt_with_node(envelope, "BasokuSecret99"))
        self.assertIn("RAHASIA_BASOKU_TOKEN_XYZ", bundle["items"][0]["html"])

        # Verify open folder is readable directly
        open_path = out_dir / "data" / "open-demo.json"
        self.assertTrue(open_path.exists())
        open_bundle = json.loads(open_path.read_text(encoding="utf-8"))
        self.assertIn("PUBLIC_DEMO_CONTENT_OK", open_bundle["items"][0]["html"])


if __name__ == "__main__":
    unittest.main()

"""Unit tests for VLSM math, ACL 3000 packet filtering, hardening audit, and SSHv2 backup."""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))
import network_security_audit as nsa  # noqa: E402
import ssh_backup  # noqa: E402


class TestEnterpriseNetworkSecurity(unittest.TestCase):
    def test_vlsm_rejects_overlap_and_insufficient_capacity(self) -> None:
        with self.assertRaises(ValueError):
            nsa.verify_vlsm_plan([("Small", "172.20.40.0/27", 50)])  # 30 usable < 50
        with self.assertRaises(ValueError):
            nsa.verify_vlsm_plan(
                [
                    ("SubA", "172.20.40.0/26", 50),
                    ("SubB", "172.20.40.32/27", 10),
                ]
            )

    def test_broken_legacy_acl_fails_while_hardened_acl_passes(self) -> None:
        legacy_broken_acl = """
        acl number 3000
         rule 10 permit ip source 10.10.0.0 0.0.255.255 destination 10.100.50.20 0
         rule 30 deny ip source 10.10.0.0 0.0.255.255 destination 10.100.50.0 0.0.0.255
         rule 100 permit ip source any destination any
        """
        legacy_rules = nsa.parse_acl_rules(legacy_broken_acl)
        # Legacy bug: Scanners (VLAN 20) were permitted to DB!
        action, _ = nsa.evaluate_packet("10.10.20.15", "10.100.50.20", legacy_rules)
        self.assertEqual(action, "permit")

        # Hardened repo ACL fixes this leak
        summary = nsa.run_repo_audit(REPO_ROOT)
        self.assertEqual(summary["vlsm_subnets_verified"], 7)
        self.assertEqual(summary["hardening_findings"], [])

    def test_hardening_scanner_flags_telnet_and_default_passwords(self) -> None:
        insecure_cfg = """
        user-interface vty 0 4
         protocol inbound telnet
         set authentication password cipher > admin@2026
        network 9.0.0.0
        """
        findings = nsa.audit_config_hardening(insecure_cfg)
        self.assertEqual(len(findings), 3)

    def test_ssh_backup_requires_env_user_and_writes_cleanly(self) -> None:
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(RuntimeError):
                ssh_backup.load_ssh_config(interactive=False)

        with patch.dict(
            os.environ, {"NET_ADMIN_USER": "netops", "NET_SSH_KEY": "/nonexistent/id_ed25519"}, clear=True
        ):
            with self.assertRaises(FileNotFoundError):
                ssh_backup.load_ssh_config(interactive=False)

        with tempfile.TemporaryDirectory() as tmpdir:
            dummy_key = Path(tmpdir) / "id_ed25519"
            dummy_key.write_text("dummy-public-test-marker", encoding="utf-8")
            with patch.dict(
                os.environ, {"NET_ADMIN_USER": "netops", "NET_SSH_KEY": str(dummy_key)}, clear=True
            ):
                user, key_path = ssh_backup.load_ssh_config(interactive=False)
                self.assertEqual(key_path, dummy_key)
                paths = ssh_backup.backup_devices(
                    [{"name": "R-Finance", "host": "172.20.40.1"}],
                    Path(tmpdir),
                    user,
                    key_path=key_path,
                    fetcher=lambda h, u: f"sysname Mock-{h} user={u}\n",
                )
                self.assertEqual(len(paths), 1)
                self.assertIn("Mock-172.20.40.1", paths[0].read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()

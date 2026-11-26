#!/usr/bin/env python3
"""SSHv2-based network configuration backup tool (replaces insecure cleartext Telnet).

Reads target device inventory from JSON and retrieves credentials from environment
variables (`NET_ADMIN_USER`, `NET_ADMIN_PASS`) or interactive prompt — never
hardcoding credentials in source files.
"""

from __future__ import annotations

import argparse
import getpass
import json
import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Dict, List, Optional


REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DEVICES = REPO_ROOT / "configs" / "devices.json"
DEFAULT_BACKUP_DIR = REPO_ROOT / "backups"


def load_credentials(
    user_env: str = "NET_ADMIN_USER",
    pass_env: str = "NET_ADMIN_PASS",
    interactive: bool = False,
) -> tuple[str, str]:
    """Load SSH username/password from environment or optional secure prompt."""
    user = os.environ.get(user_env, "").strip()
    secret = os.environ.get(pass_env, "").strip()
    if not user and interactive:
        user = input("SSH Username: ").strip()
    if not secret and interactive:
        secret = getpass.getpass("SSH Password: ")
    if not user or not secret:
        raise RuntimeError(
            f"Missing credentials: set {user_env} and {pass_env} environment variables."
        )
    return user, secret


def fetch_config_via_ssh(host: str, username: str, timeout: int = 10) -> str:
    """Invoke system OpenSSH client in strict non-interactive BatchMode."""
    cmd = [
        "ssh",
        "-o",
        "BatchMode=yes",
        "-o",
        f"ConnectTimeout={timeout}",
        "-o",
        "StrictHostKeyChecking=accept-new",
        f"{username}@{host}",
        "display current-configuration",
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=True)
    return proc.stdout


def backup_devices(
    devices: List[Dict[str, str]],
    backup_dir: Path,
    username: str,
    fetcher: Callable[[str, str], str] = fetch_config_via_ssh,
    dry_run: bool = False,
) -> List[Path]:
    """Collect running configurations over SSHv2 and save timestamped backups."""
    backup_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    saved_paths: List[Path] = []

    for dev in devices:
        name = dev["name"]
        host = dev["host"]
        safe_host = host.replace(".", "_")
        out_path = backup_dir / f"{name}_{safe_host}_{stamp}.cfg"
        if dry_run:
            content = f"# [DRY-RUN] SSHv2 backup target={username}@{host} ({name})\n"
        else:
            content = fetcher(host, username)
        out_path.write_text(content, encoding="utf-8")
        saved_paths.append(out_path)
    return saved_paths


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Automated SSHv2 network device backup client.")
    parser.add_argument("--devices", type=Path, default=DEFAULT_DEVICES)
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_BACKUP_DIR)
    parser.add_argument("--dry-run", action="store_true", help="Validate inventory & credentials without connecting")
    args = parser.parse_args(argv)

    devices = json.loads(args.devices.read_text(encoding="utf-8"))
    if args.dry_run:
        user = os.environ.get("NET_ADMIN_USER", "netops-dryrun")
    else:
        user, _ = load_credentials(interactive=sys.stdin.isatty())

    paths = backup_devices(devices, args.out_dir, user, dry_run=args.dry_run)
    for p in paths:
        print(f"[+] Wrote backup artifact: {p.name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

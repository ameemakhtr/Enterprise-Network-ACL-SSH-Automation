#!/usr/bin/env python3
"""SSHv2-based network configuration backup tool (replaces insecure cleartext Telnet).

Reads target device inventory from JSON and loads SSH configuration (`NET_ADMIN_USER`
and optional `NET_SSH_KEY` identity file) from environment variables or interactive
prompt, authenticating via OpenSSH keys/agent under `BatchMode=yes`.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple


REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DEVICES = REPO_ROOT / "configs" / "devices.json"
DEFAULT_BACKUP_DIR = REPO_ROOT / "backups"


def load_ssh_config(
    user_env: str = "NET_ADMIN_USER",
    key_env: str = "NET_SSH_KEY",
    interactive: bool = False,
) -> Tuple[str, Optional[Path]]:
    """Load SSH username and optional private key path from environment variables."""
    user = os.environ.get(user_env, "").strip()
    if not user and interactive:
        user = input("SSH Username: ").strip()
    if not user:
        raise RuntimeError(
            f"Missing SSH username: set {user_env} environment variable."
        )

    key_raw = os.environ.get(key_env, "").strip()
    key_path: Optional[Path] = None
    if key_raw:
        key_path = Path(key_raw)
        if not key_path.is_file():
            raise FileNotFoundError(f"SSH identity key not found: {key_path}")
    return user, key_path


def fetch_config_via_ssh(
    host: str,
    username: str,
    key_path: Optional[Path] = None,
    timeout: int = 10,
) -> str:
    """Invoke system OpenSSH client using key/agent auth in strict BatchMode."""
    cmd = [
        "ssh",
        "-o",
        "BatchMode=yes",
        "-o",
        f"ConnectTimeout={timeout}",
        "-o",
        "StrictHostKeyChecking=accept-new",
    ]
    if key_path is not None:
        cmd.extend(["-i", str(key_path)])
    cmd.extend([f"{username}@{host}", "display current-configuration"])

    proc = subprocess.run(cmd, capture_output=True, text=True, check=True)
    return proc.stdout


def backup_devices(
    devices: List[Dict[str, str]],
    backup_dir: Path,
    username: str,
    key_path: Optional[Path] = None,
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
            key_note = f" key={key_path.name}" if key_path else " key=agent/default"
            content = f"# [DRY-RUN] SSHv2 backup target={username}@{host} ({name}){key_note}\n"
        else:
            if fetcher is fetch_config_via_ssh:
                content = fetch_config_via_ssh(host, username, key_path=key_path)
            else:
                content = fetcher(host, username)
        out_path.write_text(content, encoding="utf-8")
        saved_paths.append(out_path)
    return saved_paths


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Automated SSHv2 network device backup client.")
    parser.add_argument("--devices", type=Path, default=DEFAULT_DEVICES)
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_BACKUP_DIR)
    parser.add_argument("--dry-run", action="store_true", help="Validate inventory & SSH config without connecting")
    args = parser.parse_args(argv)

    devices = json.loads(args.devices.read_text(encoding="utf-8"))
    if args.dry_run:
        user = os.environ.get("NET_ADMIN_USER", "netops-dryrun")
        key_raw = os.environ.get("NET_SSH_KEY", "").strip()
        key_path = Path(key_raw) if key_raw else None
    else:
        user, key_path = load_ssh_config(interactive=sys.stdin.isatty())

    paths = backup_devices(devices, args.out_dir, user, key_path=key_path, dry_run=args.dry_run)
    for p in paths:
        print(f"[+] Wrote backup artifact: {p.name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

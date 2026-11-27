# Enterprise Network Security: VLSM, ACL Firewalling & SSHv2 Automation

[![CI](https://github.com/ameemakhtr/Enterprise-Network-ACL-SSH-Automation/actions/workflows/ci.yml/badge.svg)](https://github.com/ameemakhtr/Enterprise-Network-ACL-SSH-Automation/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](./LICENSE)

Hardened multi-pod enterprise network architecture derived from a **Huawei eNSP warehouse topology (`CCN`)**, covering **VLAN segmentation**, **VLSM subnetting**, **VRRP high availability**, **least-privilege Data Center ACL filtering (`ACL 3000`)**, **SSHv2 AAA management**, and supporting offline policy verification scripts.

> **Author:** Ameem Akhtar  
> **Focus:** Network Segmentation, Access-Control Design, VRP Hardening & Config Verification

---

## Problem Statement & Objective

Enterprise campus/warehouse topologies often suffer from flat routing, cleartext remote management (Telnet), hardcoded automation passwords, and overly permissive firewall wildcards that accidentally expose critical databases. Starting from an academic Huawei VRP baseline, this project eliminates those weaknesses through least-privilege ACL segmentation, SSHv2 hardening, and automated Python verification.

---

## Security Refactoring Highlights

This repository takes an academic Huawei VRP multi-pod enterprise warehouse design and **fixes common security anti-patterns** with automated Python verification:

| Component | Legacy Baseline Issue | Hardened Implementation |
| :--- | :--- | :--- |
| **Remote Management** | Cleartext Telnet (TCP/23) + hardcoded script credentials | **SSHv2 (STelnet) + AAA** (`protocol inbound ssh`), idle timeout, env-configured SSH identity/user |
| **Data Center ACL 3000** | Broad `10.10.0.0/16` wildcard leaked Scanners VLAN to DB and missed Finance VLAN 40 | Explicit least-privilege permit for **VLAN 10 (`10.10.10.0/24`)** & **VLAN 40 (`172.20.40.0/26`)** + explicit `deny` to `10.100.50.0/24` |
| **Mesh Routing** | Public `9.0.0.0` range under RIPv2 | **RFC 1918 (`10.200.0.0/16`) OSPF Area 0** |
| **Backup Client** | Deprecated `telnetlib` + `172.20.100.1` IP mismatch | Non-interactive **SSHv2 (`BatchMode=yes`)** client aligned to Finance gateway `172.20.40.1` |

---

## Repository Structure

* **Core Network Configs:**
  * [`configs/acl_3000_datacenter.cfg`](./configs/acl_3000_datacenter.cfg) — Hardened Data Center border ACL (`3000`) isolating the Inventory Database (`10.100.50.20`).
  * [`configs/huawei_vrp_hardened.cfg`](./configs/huawei_vrp_hardened.cfg) — VLSM Router-on-a-Stick, SSHv2/AAA VTY hardening, VRRP failover, and RFC 1918 OSPF snippets.
  * [`configs/devices.json`](./configs/devices.json) — Target router inventory for backup workflows.
* **Supporting Verification & Backup Helpers:**
  * [`scripts/network_security_audit.py`](./scripts/network_security_audit.py) — Offline VLSM overlap checker, wildcard ACL simulator, and config hardening check.
  * [`scripts/ssh_backup.py`](./scripts/ssh_backup.py) — Key/agent-based SSHv2 config backup helper (`NET_ADMIN_USER`, `NET_SSH_KEY`, `--dry-run` supported).
  * [`tests/test_network_security.py`](./tests/test_network_security.py) — Automated unit tests verifying VLSM math, ACL behavior, hardening checks, and dry-run backup paths.

---

## Verify Locally

```bash
# Run VLSM, ACL 3000 packet simulation, and config hardening audit
python scripts/network_security_audit.py

# Dry-run SSHv2 backup inventory pipeline
python scripts/ssh_backup.py --dry-run

# Run automated unit tests
python -m unittest discover -s tests -v
```

---

## Verified Outcomes & Conclusion

* **Zero IP Overlaps:** Verified `7` non-overlapping VLSM and multi-pod subnets matching exact department host requirements.
* **Data Center Isolation Restored:** ACL 3000 packet simulations confirm only `VLAN 10` (Operations) and `VLAN 40` (Finance) reach the Inventory DB (`10.100.50.20`), while `VLAN 20` Scanners and `VLAN 50` Legal are explicitly blocked.
* **Hardening & Backup Hygiene:** Static config auditing reports `0` legacy findings (no Telnet, weak credentials, or `9.0.0.0` routing), and `ssh_backup.py` uses environment SSH config (`NET_ADMIN_USER` / optional `NET_SSH_KEY`) with `BatchMode=yes` key-based authentication.

---

## Notes
All IP addresses (`10.10.x.x`, `172.20.40.x`, `10.100.50.x`, `10.200.x.x`, `192.168.100.x`) are private RFC 1918 simulation lab addresses. No real network credentials or live router configurations are stored in this repository.

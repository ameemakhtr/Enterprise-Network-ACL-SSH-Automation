# Enterprise Network Security: VLSM, ACL Firewalling & SSHv2 Automation

[![CI](https://github.com/ameemakhtr/Enterprise-Network-ACL-SSH-Automation/actions/workflows/ci.yml/badge.svg)](https://github.com/ameemakhtr/Enterprise-Network-ACL-SSH-Automation/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](./LICENSE)

Security-hardened enterprise multi-pod network architecture and Python verification suite covering **VLAN segmentation**, **VLSM subnet engineering**, **VRRP high availability**, **least-privilege Data Center ACL filtering**, **SSHv2 AAA management**, and automated device backup tooling.

> **Author:** Ameem Akhtar  
> **Focus:** Network Security Engineering, Segmentation, ACL Verification & Secure Automation

---

## Security Refactoring Highlights

This repository takes an academic Huawei VRP multi-pod enterprise warehouse design and **fixes common security anti-patterns** with automated Python verification:

| Component | Legacy Baseline Issue | Hardened Implementation |
| :--- | :--- | :--- |
| **Remote Management** | Cleartext Telnet (TCP/23) + hardcoded script credentials | **SSHv2 (STelnet) + AAA** (`protocol inbound ssh`), idle timeout, env-var credential loading |
| **Data Center ACL 3000** | Broad `10.10.0.0/16` wildcard leaked Scanners VLAN to DB and missed Finance VLAN 40 | Explicit least-privilege permit for **VLAN 10 (`10.10.10.0/24`)** & **VLAN 40 (`172.20.40.0/26`)** + explicit `deny` to `10.100.50.0/24` |
| **Mesh Routing** | Public `9.0.0.0` range under RIPv2 | **RFC 1918 (`10.200.0.0/16`) OSPF Area 0** |
| **Backup Client** | Deprecated `telnetlib` + `172.20.100.1` IP mismatch | Non-interactive **SSHv2 (`BatchMode=yes`)** client aligned to Finance gateway `172.20.40.1` |

---

## Repository Structure

* [`configs/acl_3000_datacenter.cfg`](./configs/acl_3000_datacenter.cfg) — Hardened Data Center border ACL (`3000`) isolating the Inventory Database (`10.100.50.20`).
* [`configs/huawei_vrp_hardened.cfg`](./configs/huawei_vrp_hardened.cfg) — VLSM Router-on-a-Stick, SSHv2/AAA VTY hardening, VRRP failover, and RFC 1918 OSPF snippets.
* [`configs/devices.json`](./configs/devices.json) — Target router inventory for backup automation.
* [`scripts/network_security_audit.py`](./scripts/network_security_audit.py) — VLSM overlap/capacity checker, Huawei wildcard ACL packet simulator, and VRP config hardening auditor.
* [`scripts/ssh_backup.py`](./scripts/ssh_backup.py) — Environment-credentialed SSHv2 config backup script (`--dry-run` supported).
* [`tests/test_network_security.py`](./tests/test_network_security.py) — Unit tests verifying VLSM math, legacy vs. hardened ACL behavior, config hardening scanner, and SSH backup failure/success paths.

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

## Notes
All IP addresses (`10.10.x.x`, `172.20.40.x`, `10.100.50.x`, `10.200.x.x`, `192.168.100.x`) are private RFC 1918 simulation lab addresses. No real network credentials or live router configurations are stored in this repository.

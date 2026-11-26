#!/usr/bin/env python3
"""Enterprise Network VLSM verifier, Huawei ACL 3000 simulator, and config hardening auditor."""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple


REPO_ROOT = Path(__file__).resolve().parents[1]

ACL_RULE_RE = re.compile(
    r"^\s*rule\s+(\d+)\s+(permit|deny)\s+ip\s+"
    r"source\s+(\S+)(?:\s+(\S+))?\s+"
    r"destination\s+(\S+)(?:\s+(\S+))?",
    re.IGNORECASE,
)


@dataclass
class SubnetAllocation:
    name: str
    cidr: str
    required_hosts: int
    usable_hosts: int
    gateway: str
    broadcast: str


@dataclass
class ACLRule:
    rule_id: int
    action: str
    src_ip: Optional[ipaddress.IPv4Address]
    src_wildcard: Optional[int]
    dst_ip: Optional[ipaddress.IPv4Address]
    dst_wildcard: Optional[int]


def wildcard_match(
    addr: ipaddress.IPv4Address,
    pattern_ip: Optional[ipaddress.IPv4Address],
    wildcard_mask: Optional[int],
) -> bool:
    """Match an IPv4 address against a Huawei/Cisco wildcard mask (0=must match, 1=ignore)."""
    if pattern_ip is None:
        return True
    mask = 0 if wildcard_mask is None else wildcard_mask
    return (int(addr) & (~mask & 0xFFFFFFFF)) == (int(pattern_ip) & (~mask & 0xFFFFFFFF))


def _parse_endpoint(token: str, mask_token: Optional[str]) -> Tuple[Optional[ipaddress.IPv4Address], Optional[int]]:
    if token.lower() == "any":
        return None, None
    ip = ipaddress.IPv4Address(token)
    if mask_token is None or mask_token == "0":
        return ip, 0
    return ip, int(ipaddress.IPv4Address(mask_token))


def parse_acl_rules(acl_text: str) -> List[ACLRule]:
    """Parse Huawei extended ACL lines into sorted ACLRule records."""
    rules: List[ACLRule] = []
    for line in acl_text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        m = ACL_RULE_RE.match(stripped)
        if not m:
            continue
        rule_id = int(m.group(1))
        action = m.group(2).lower()
        src_ip, src_wc = _parse_endpoint(m.group(3), m.group(4))
        dst_ip, dst_wc = _parse_endpoint(m.group(5), m.group(6))
        rules.append(ACLRule(rule_id, action, src_ip, src_wc, dst_ip, dst_wc))
    return sorted(rules, key=lambda r: r.rule_id)


def evaluate_packet(src: str, dst: str, rules: List[ACLRule]) -> Tuple[str, Optional[int]]:
    """Simulate sequential first-match ACL evaluation for a source/destination IP pair."""
    src_addr = ipaddress.IPv4Address(src)
    dst_addr = ipaddress.IPv4Address(dst)
    for rule in rules:
        if wildcard_match(src_addr, rule.src_ip, rule.src_wildcard) and wildcard_match(
            dst_addr, rule.dst_ip, rule.dst_wildcard
        ):
            return rule.action, rule.rule_id
    return "deny", None


def verify_vlsm_plan(allocations: List[Tuple[str, str, int]]) -> List[SubnetAllocation]:
    """Verify VLSM host capacities and ensure zero IP range overlaps."""
    networks: List[Tuple[str, ipaddress.IPv4Network]] = []
    results: List[SubnetAllocation] = []
    for name, cidr, req_hosts in allocations:
        net = ipaddress.IPv4Network(cidr, strict=True)
        usable = max(0, net.num_addresses - 2)
        if usable < req_hosts:
            raise ValueError(
                f"{name} ({cidr}) supports {usable} usable hosts, needs {req_hosts}"
            )
        for prev_name, prev_net in networks:
            if net.overlaps(prev_net):
                raise ValueError(f"Subnet overlap: {name} ({net}) overlaps {prev_name} ({prev_net})")
        networks.append((name, net))
        hosts = list(net.hosts())
        results.append(
            SubnetAllocation(
                name=name,
                cidr=str(net),
                required_hosts=req_hosts,
                usable_hosts=usable,
                gateway=str(hosts[0]),
                broadcast=str(net.broadcast_address),
            )
        )
    return results


def audit_config_hardening(cfg_text: str) -> List[str]:
    """Check active VRP config lines for insecure remote access, weak creds, or public IPs."""
    active_lines = [
        line for line in cfg_text.splitlines() if line.strip() and not line.strip().startswith("#")
    ]
    active_text = "\n".join(active_lines).lower()
    findings: List[str] = []
    if re.search(r"\btelnet\b|\btelnetlib\b|protocol inbound telnet", active_text):
        findings.append("Insecure cleartext Telnet protocol referenced")
    if re.search(r"password\s+(?:cipher\s*>\s*)?admin@?\d*\b", active_text):
        findings.append("Hardcoded weak/default credential detected")
    if re.search(r"^\s*network\s+9\.0\.0\.0\b", active_text, re.MULTILINE):
        findings.append("Non-RFC1918 public address space (9.0.0.0) used internally")
    return findings


def run_repo_audit(repo_root: Path = REPO_ROOT) -> Dict[str, object]:
    """Execute full VLSM verification, ACL 3000 simulation, and config hardening checks."""
    vlsm_plan = [
        ("VLAN 10 - Warehouse Robots", "10.10.10.0/24", 100),
        ("VLAN 20 - Handheld Scanners", "10.10.20.0/24", 100),
        ("VLAN 30 - Warehouse Admin", "10.10.30.0/24", 30),
        ("VLAN 40 - Finance (VLSM)", "172.20.40.0/26", 50),
        ("VLAN 50 - Legal (VLSM)", "172.20.40.64/28", 12),
        ("Data Center Subnet", "10.100.50.0/24", 20),
        ("Drone Mesh (RFC1918)", "10.200.1.0/30", 2),
    ]
    verified_vlsm = verify_vlsm_plan(vlsm_plan)

    acl_text = (repo_root / "configs" / "acl_3000_datacenter.cfg").read_text(encoding="utf-8")
    rules = parse_acl_rules(acl_text)

    packet_tests = [
        ("VLAN 10 Ops -> Inventory DB", "10.10.10.25", "10.100.50.20", "permit"),
        ("VLAN 40 Finance -> Inventory DB", "172.20.40.15", "10.100.50.20", "permit"),
        ("VLAN 20 Scanners -> Inventory DB (Blocked)", "10.10.20.12", "10.100.50.20", "deny"),
        ("VLAN 50 Legal -> Data Center (Blocked)", "172.20.40.70", "10.100.50.25", "deny"),
    ]
    sim_results = []
    for label, src, dst, expected in packet_tests:
        action, matched_rule = evaluate_packet(src, dst, rules)
        if action != expected:
            raise AssertionError(
                f"ACL simulation mismatch for '{label}': expected {expected}, got {action} (rule {matched_rule})"
            )
        sim_results.append(
            {"case": label, "src": src, "dst": dst, "action": action, "rule": matched_rule}
        )

    hardened_cfg = (repo_root / "configs" / "huawei_vrp_hardened.cfg").read_text(encoding="utf-8")
    hardening_findings = audit_config_hardening(hardened_cfg)
    if hardening_findings:
        raise AssertionError(f"Hardened config failed audit: {hardening_findings}")

    return {
        "vlsm_subnets_verified": len(verified_vlsm),
        "acl_simulations": sim_results,
        "hardening_findings": hardening_findings,
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Verify VLSM plan, ACL 3000 policy, and VRP hardening.")
    parser.add_argument("--json", action="store_true", help="Print output as JSON")
    args = parser.parse_args(argv)

    summary = run_repo_audit(REPO_ROOT)
    if args.json:
        print(json.dumps(summary, indent=2))
    else:
        print(f"[+] Verified {summary['vlsm_subnets_verified']} non-overlapping VLSM/Pod subnets")
        for item in summary["acl_simulations"]:  # type: ignore[attr-defined]
            print(f"[+] ACL 3000 [{item['action'].upper()} rule {item['rule']}]: {item['case']}")
        print(f"[+] Hardening audit findings on hardened VRP config: {len(summary['hardening_findings'])}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""
================================================================================
 Azure Activity Log Suspicious Behavior Analyzer
 CyberZag Security Portfolio — Lab 03
================================================================================
 Author      : CyberZag
 Created     : 2026-08-12
 Description : Connects to the Azure Monitor Activity Log API to detect
               suspicious administrative actions in an Azure subscription.
               Detects: resource deletions, role assignments, policy changes,
               firewall modifications, Key Vault access, and logging tampering.

 MITRE ATT&CK Coverage:
   T1562.001 — Impair Defenses: Disable or Modify Tools
   T1562.007 — Impair Defenses: Disable or Modify Cloud Firewall
   T1078.004 — Valid Accounts: Cloud Accounts
   T1485     — Data Destruction
   T1552.001 — Unsecured Credentials: Credentials In Files

 Usage:
   # Demo mode (no Azure connection required):
   python activity_log_analyzer.py --mock

   # Live Azure subscription (last 7 days):
   python activity_log_analyzer.py --subscription-id <SUBSCRIPTION_ID>

   # Specify lookback period and resource group:
   python activity_log_analyzer.py --subscription-id <ID> --days 30 \
       --resource-group production-rg

 Requirements:
   pip install azure-mgmt-monitor azure-identity colorama python-dateutil
================================================================================
"""

import argparse
import json
import os
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any

# colorama: cross-platform colored terminal output
# init(autoreset=True) resets color after every print() call automatically
try:
    from colorama import Fore, Style, init as colorama_init
    colorama_init(autoreset=True)
    COLORS_AVAILABLE = True
except ImportError:
    # Graceful fallback if colorama is not installed
    print("[WARN] colorama not installed. Output will be plain text.")
    print("       Run: pip install colorama")
    COLORS_AVAILABLE = False

    # Create dummy objects so the rest of the code doesn't break
    class _DummyFore:
        RED = YELLOW = GREEN = CYAN = WHITE = MAGENTA = RESET = ""
    class _DummyStyle:
        BRIGHT = RESET_ALL = DIM = ""
    Fore = _DummyFore()
    Style = _DummyStyle()

# Azure SDK imports — only needed for live mode (not --mock)
# We import lazily inside functions to keep --mock mode dependency-free
AZURE_AVAILABLE = True
try:
    from azure.identity import DefaultAzureCredential
    from azure.mgmt.monitor import MonitorManagementClient
except ImportError:
    AZURE_AVAILABLE = False


# ==============================================================================
#  DETECTION RULES TABLE
#  Each rule defines:
#    - operation_pattern : substring to match in the ARM operation name (lowercase)
#    - severity          : CRITICAL / WARNING / INFO
#    - mitre             : MITRE ATT&CK technique ID
#    - mitre_name        : Human-readable technique name
#    - description       : What this finding means for an analyst
# ==============================================================================
DETECTION_RULES = [
    # ---- CRITICAL: Privilege Escalation / Account Takeover ----
    {
        "operation_pattern": "microsoft.authorization/roleassignments/write",
        "severity": "CRITICAL",
        "mitre": "T1078.004",
        "mitre_name": "Valid Accounts: Cloud Accounts",
        "description": "New Azure RBAC role assignment — potential privilege escalation",
    },
    {
        "operation_pattern": "microsoft.authorization/roleassignments/delete",
        "severity": "WARNING",
        "mitre": "T1078.004",
        "mitre_name": "Valid Accounts: Cloud Accounts",
        "description": "Role assignment removed — verify if authorized deprovisioning",
    },
    # ---- CRITICAL: Data Destruction ----
    {
        "operation_pattern": "microsoft.resources/resourcegroups/delete",
        "severity": "CRITICAL",
        "mitre": "T1485",
        "mitre_name": "Data Destruction",
        "description": "Resource group deletion — EXTREME IMPACT, all resources destroyed",
    },
    {
        "operation_pattern": "microsoft.storage/storageaccounts/delete",
        "severity": "CRITICAL",
        "mitre": "T1485",
        "mitre_name": "Data Destruction",
        "description": "Storage account deleted — potential permanent data loss",
    },
    {
        "operation_pattern": "microsoft.compute/virtualmachines/delete",
        "severity": "INFO",
        "mitre": "T1485",
        "mitre_name": "Data Destruction",
        "description": "Virtual machine deleted — verify if authorized decommission",
    },
    {
        "operation_pattern": "microsoft.compute/disks/delete",
        "severity": "WARNING",
        "mitre": "T1485",
        "mitre_name": "Data Destruction",
        "description": "Managed disk deleted — potential data destruction",
    },
    # ---- CRITICAL: Defense Evasion — Killing Logging ----
    {
        "operation_pattern": "microsoft.insights/diagnosticsettings/delete",
        "severity": "CRITICAL",
        "mitre": "T1562.001",
        "mitre_name": "Impair Defenses: Disable or Modify Tools",
        "description": "Diagnostic settings deleted — attacker may be killing log collection",
    },
    {
        "operation_pattern": "microsoft.insights/diagnosticsettings/write",
        "severity": "WARNING",
        "mitre": "T1562.001",
        "mitre_name": "Impair Defenses: Disable or Modify Tools",
        "description": "Diagnostic settings modified — verify logging destinations unchanged",
    },
    # ---- WARNING: Policy Tampering ----
    {
        "operation_pattern": "microsoft.authorization/policyassignments/delete",
        "severity": "WARNING",
        "mitre": "T1562.001",
        "mitre_name": "Impair Defenses: Disable or Modify Tools",
        "description": "Azure Policy assignment deleted — compliance guardrail removed",
    },
    {
        "operation_pattern": "microsoft.authorization/policydefinitions/delete",
        "severity": "WARNING",
        "mitre": "T1562.001",
        "mitre_name": "Impair Defenses: Disable or Modify Tools",
        "description": "Azure Policy definition deleted — custom policy removed",
    },
    # ---- WARNING: Firewall / Network Modifications ----
    {
        "operation_pattern": "microsoft.network/networksecuritygroups/securityrules/write",
        "severity": "WARNING",
        "mitre": "T1562.007",
        "mitre_name": "Impair Defenses: Disable or Modify Cloud Firewall",
        "description": "NSG security rule modified — verify no inbound rules opened",
    },
    {
        "operation_pattern": "microsoft.network/networksecuritygroups/delete",
        "severity": "CRITICAL",
        "mitre": "T1562.007",
        "mitre_name": "Impair Defenses: Disable or Modify Cloud Firewall",
        "description": "Network Security Group deleted — firewall protection removed",
    },
    {
        "operation_pattern": "microsoft.network/azurefirewalls/delete",
        "severity": "CRITICAL",
        "mitre": "T1562.007",
        "mitre_name": "Impair Defenses: Disable or Modify Cloud Firewall",
        "description": "Azure Firewall deleted — perimeter defense removed",
    },
    # ---- WARNING: Key Vault — Credential Access ----
    {
        "operation_pattern": "microsoft.keyvault/vaults/secrets/read",
        "severity": "WARNING",
        "mitre": "T1552.001",
        "mitre_name": "Unsecured Credentials: Credentials In Files",
        "description": "Key Vault secret accessed — verify principal and context",
    },
    {
        "operation_pattern": "microsoft.keyvault/vaults/delete",
        "severity": "CRITICAL",
        "mitre": "T1485",
        "mitre_name": "Data Destruction",
        "description": "Key Vault deleted — all secrets, keys, and certs may be lost",
    },
    {
        "operation_pattern": "microsoft.keyvault/vaults/write",
        "severity": "INFO",
        "mitre": "T1552.001",
        "mitre_name": "Unsecured Credentials: Credentials In Files",
        "description": "Key Vault configuration modified — verify access policies unchanged",
    },
]


# ==============================================================================
#  MOCK DATA — Realistic sample Azure Activity Log events
#  Used with the --mock flag. Mirrors the structure returned by the Azure SDK.
#  This lets you demo the tool without an Azure subscription.
# ==============================================================================
MOCK_EVENTS = [
    {
        "timestamp": "2026-08-11T02:13:44Z",
        "operation_name": "Microsoft.Authorization/roleAssignments/write",
        "caller": "unknown-svc@contoso.onmicrosoft.com",
        "status": "Succeeded",
        "resource_id": "/subscriptions/abc123/resourceGroups/prod-rg",
        "resource_group": "prod-rg",
        "subscription_id": "abc123-sub-id",
        "correlation_id": "corr-001-aaa",
        "ip_address": "203.0.113.47",    # Reserved documentation address used as suspicious sample data
    },
    {
        "timestamp": "2026-08-11T02:47:19Z",
        "operation_name": "Microsoft.Insights/diagnosticSettings/delete",
        "caller": "unknown-svc@contoso.onmicrosoft.com",
        "status": "Succeeded",
        "resource_id": "/subscriptions/abc123/resourceGroups/prod-rg/providers/Microsoft.Storage/storageAccounts/prodstore",
        "resource_group": "prod-rg",
        "subscription_id": "abc123-sub-id",
        "correlation_id": "corr-001-bbb",
        "ip_address": "203.0.113.47",
    },
    {
        "timestamp": "2026-08-11T03:02:55Z",
        "operation_name": "Microsoft.Resources/resourceGroups/delete",
        "caller": "unknown-svc@contoso.onmicrosoft.com",
        "status": "Succeeded",
        "resource_id": "/subscriptions/abc123/resourceGroups/backup-rg",
        "resource_group": "backup-rg",
        "subscription_id": "abc123-sub-id",
        "correlation_id": "corr-001-ccc",
        "ip_address": "203.0.113.47",
    },
    {
        "timestamp": "2026-08-10T14:32:01Z",
        "operation_name": "Microsoft.Network/networkSecurityGroups/securityRules/write",
        "caller": "dev-admin@contoso.onmicrosoft.com",
        "status": "Succeeded",
        "resource_id": "/subscriptions/abc123/resourceGroups/infra-rg/providers/Microsoft.Network/networkSecurityGroups/infra-nsg",
        "resource_group": "infra-rg",
        "subscription_id": "abc123-sub-id",
        "correlation_id": "corr-002-ddd",
        "ip_address": "10.0.1.55",
    },
    {
        "timestamp": "2026-08-09T11:18:30Z",
        "operation_name": "Microsoft.Authorization/policyAssignments/delete",
        "caller": "policy-svc@contoso.onmicrosoft.com",
        "status": "Succeeded",
        "resource_id": "/subscriptions/abc123/providers/Microsoft.Authorization/policyAssignments/require-mfa",
        "resource_group": "",
        "subscription_id": "abc123-sub-id",
        "correlation_id": "corr-003-eee",
        "ip_address": "198.51.100.12",
    },
    {
        "timestamp": "2026-08-10T08:55:14Z",
        "operation_name": "Microsoft.KeyVault/vaults/secrets/read",
        "caller": "app-service-prod@contoso.onmicrosoft.com",
        "status": "Succeeded",
        "resource_id": "/subscriptions/abc123/resourceGroups/prod-rg/providers/Microsoft.KeyVault/vaults/prod-keyvault",
        "resource_group": "prod-rg",
        "subscription_id": "abc123-sub-id",
        "correlation_id": "corr-004-fff",
        "ip_address": "10.0.2.10",
    },
    {
        "timestamp": "2026-08-08T09:00:12Z",
        "operation_name": "Microsoft.Compute/virtualMachines/delete",
        "caller": "dev-ops@contoso.onmicrosoft.com",
        "status": "Succeeded",
        "resource_id": "/subscriptions/abc123/resourceGroups/dev-rg/providers/Microsoft.Compute/virtualMachines/dev-vm-01",
        "resource_group": "dev-rg",
        "subscription_id": "abc123-sub-id",
        "correlation_id": "corr-005-ggg",
        "ip_address": "192.168.1.101",
    },
    {
        "timestamp": "2026-08-07T16:45:00Z",
        "operation_name": "Microsoft.Storage/storageAccounts/delete",
        "caller": "intern-user@contoso.onmicrosoft.com",    # Suspicious: intern has delete perms?
        "status": "Succeeded",
        "resource_id": "/subscriptions/abc123/resourceGroups/dev-rg/providers/Microsoft.Storage/storageAccounts/devbackup2024",
        "resource_group": "dev-rg",
        "subscription_id": "abc123-sub-id",
        "correlation_id": "corr-006-hhh",
        "ip_address": "192.168.1.200",
    },
    # Normal/benign events that should NOT trigger alerts (to show noise filtering)
    {
        "timestamp": "2026-08-12T10:00:00Z",
        "operation_name": "Microsoft.Compute/virtualMachines/start",
        "caller": "dev-ops@contoso.onmicrosoft.com",
        "status": "Succeeded",
        "resource_id": "/subscriptions/abc123/resourceGroups/dev-rg/providers/Microsoft.Compute/virtualMachines/dev-vm-02",
        "resource_group": "dev-rg",
        "subscription_id": "abc123-sub-id",
        "correlation_id": "corr-007-iii",
        "ip_address": "192.168.1.101",
    },
    {
        "timestamp": "2026-08-12T11:30:00Z",
        "operation_name": "Microsoft.Web/sites/write",
        "caller": "web-deploy@contoso.onmicrosoft.com",
        "status": "Succeeded",
        "resource_id": "/subscriptions/abc123/resourceGroups/web-rg/providers/Microsoft.Web/sites/contoso-app",
        "resource_group": "web-rg",
        "subscription_id": "abc123-sub-id",
        "correlation_id": "corr-008-jjj",
        "ip_address": "10.0.3.50",
    },
]


# ==============================================================================
#  HELPER FUNCTIONS
# ==============================================================================

def print_banner():
    """Print the tool banner with version and timestamp."""
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    banner = f"""
{Fore.CYAN}{Style.BRIGHT}
+==================================================================+
|     AZURE ACTIVITY LOG -- SUSPICIOUS BEHAVIOR ANALYZER          |
|     CyberZag Security | Lab 03 | {now} UTC  |
+==================================================================+
{Style.RESET_ALL}"""
    print(banner)


def severity_color(severity: str) -> str:
    """
    Return the colorama color code for a given severity level.
    RED = CRITICAL (immediate action required)
    YELLOW = WARNING (investigate within 24 hours)
    GREEN = INFO (review and verify)
    """
    color_map = {
        "CRITICAL": Fore.RED + Style.BRIGHT,
        "WARNING":  Fore.YELLOW + Style.BRIGHT,
        "INFO":     Fore.GREEN,
    }
    return color_map.get(severity, Fore.WHITE)


def match_event_to_rule(event: dict) -> dict | None:
    """
    Compare an event's operation name against all detection rules.
    Returns the first matching rule dict, or None if no match.

    We match on lowercase substrings so partial paths work correctly.
    For example, 'microsoft.authorization/roleassignments/write' will match
    even if the event contains extra path segments.
    """
    operation = event.get("operation_name", "").lower()
    for rule in DETECTION_RULES:
        if rule["operation_pattern"] in operation:
            return rule
    return None


def is_off_hours(timestamp_str: str) -> bool:
    """
    Returns True if the event occurred outside business hours (UTC).
    'Business hours' defined as Monday-Friday, 06:00-20:00 UTC.
    Off-hours events are flagged for additional scrutiny — attackers often
    act when defenders are not actively monitoring dashboards.
    """
    try:
        # Parse ISO 8601 format (e.g., "2026-08-11T02:13:44Z")
        ts = datetime.strptime(timestamp_str, "%Y-%m-%dT%H:%M:%SZ")
        hour = ts.hour
        weekday = ts.weekday()   # 0=Monday, 6=Sunday
        is_weekend = weekday >= 5
        is_outside_hours = hour < 6 or hour >= 20
        return is_weekend or is_outside_hours
    except (ValueError, TypeError):
        return False


def format_timestamp(ts_str: str) -> str:
    """Convert ISO 8601 timestamp to readable format for display."""
    try:
        dt = datetime.strptime(ts_str, "%Y-%m-%dT%H:%M:%SZ")
        return dt.strftime("%Y-%m-%d %H:%M:%S UTC")
    except (ValueError, TypeError):
        return ts_str


def truncate_resource_id(resource_id: str, max_len: int = 80) -> str:
    """Shorten long ARM resource IDs for readable console output."""
    if len(resource_id) > max_len:
        return resource_id[:40] + "..." + resource_id[-20:]
    return resource_id


# ==============================================================================
#  CORE ANALYSIS ENGINE
# ==============================================================================

def analyze_events(events: list[dict]) -> list[dict]:
    """
    Iterate through all events and apply detection rules.
    Returns a list of 'finding' dicts — enriched events that matched a rule.

    Each finding includes:
      - All original event fields
      - The matched detection rule (severity, MITRE, description)
      - Additional contextual notes (e.g., off-hours flag)
    """
    findings = []

    for event in events:
        rule = match_event_to_rule(event)
        if rule is None:
            # This event doesn't match any suspicious pattern — skip it
            continue

        # Build the finding by merging the event with the matched rule
        finding = {
            "timestamp":      event.get("timestamp", ""),
            "severity":       rule["severity"],
            "operation":      event.get("operation_name", ""),
            "resource_id":    event.get("resource_id", ""),
            "resource_group": event.get("resource_group", ""),
            "caller":         event.get("caller", "UNKNOWN"),
            "status":         event.get("status", ""),
            "ip_address":     event.get("ip_address", "N/A"),
            "correlation_id": event.get("correlation_id", ""),
            "mitre":          rule["mitre"],
            "mitre_name":     rule["mitre_name"],
            "description":    rule["description"],
            "off_hours":      is_off_hours(event.get("timestamp", "")),
        }

        # Escalate severity to CRITICAL if activity is off-hours
        # This mirrors real SOC logic: same action at 3am is more suspicious
        if finding["off_hours"] and finding["severity"] == "WARNING":
            finding["severity"] = "CRITICAL"
            finding["description"] += " [ESCALATED: off-hours activity]"

        findings.append(finding)

    # Sort findings chronologically — critical for building attack timelines
    findings.sort(key=lambda x: x["timestamp"])
    return findings


# ==============================================================================
#  DISPLAY FUNCTIONS
# ==============================================================================

def print_findings(findings: list[dict]):
    """
    Print all flagged findings to the console with color-coded severity.
    Groups output by severity (CRITICAL first, then WARNING, then INFO).
    """
    if not findings:
        print(f"\n{Fore.GREEN}[+] No suspicious events detected in the specified window.{Style.RESET_ALL}")
        return

    print(f"\n{Fore.CYAN}{Style.BRIGHT}{'='*66}")
    print(f"  SUSPICIOUS FINDINGS -- {len(findings)} event(s) flagged")
    print(f"{'='*66}{Style.RESET_ALL}")

    # Print CRITICAL findings first for immediate visibility
    for severity_level in ["CRITICAL", "WARNING", "INFO"]:
        level_findings = [f for f in findings if f["severity"] == severity_level]
        if not level_findings:
            continue

        for finding in level_findings:
            color = severity_color(finding["severity"])
            ts    = format_timestamp(finding["timestamp"])
            rid   = truncate_resource_id(finding["resource_id"])
            off   = " [OFF-HOURS]" if finding["off_hours"] else ""

            # Print the formatted finding block
            print(f"\n{color}[{finding['severity']}]{off} {ts}{Style.RESET_ALL}")
            print(f"  {'Operation':<11}: {finding['operation']}")
            print(f"  {'Resource':<11}: {rid}")
            print(f"  {'Caller':<11}: {finding['caller']}")
            print(f"  {'Status':<11}: {finding['status']}")
            print(f"  {'IP Address':<11}: {finding['ip_address']}")
            print(f"  {'MITRE':<11}: {color}{finding['mitre']} -- {finding['mitre_name']}{Style.RESET_ALL}")
            print(f"  {'Note':<11}: {finding['description']}")
            print(f"  {Fore.WHITE}{'CorrelID':<11}: {finding['correlation_id']}{Style.RESET_ALL}")
            print(f"  {'-'*62}")


def print_summary(findings: list[dict], total_events: int):
    """
    Print a summary dashboard: severity counts, top callers, and MITRE coverage.
    """
    critical = sum(1 for f in findings if f["severity"] == "CRITICAL")
    warning  = sum(1 for f in findings if f["severity"] == "WARNING")
    info     = sum(1 for f in findings if f["severity"] == "INFO")

    # Count how many flagged events each unique caller is responsible for
    caller_counts = Counter(f["caller"] for f in findings)

    print(f"\n{Fore.CYAN}{Style.BRIGHT}{'='*66}")
    print("  SEVERITY SUMMARY")
    print(f"{'='*66}{Style.RESET_ALL}")
    print(f"  Total events scanned : {total_events}")
    print(f"  Suspicious findings  : {len(findings)}")
    print(f"  {Fore.RED}{Style.BRIGHT}[CRITICAL] {critical} finding(s){Style.RESET_ALL}  -- Immediate action required")
    print(f"  {Fore.YELLOW}{Style.BRIGHT}[WARNING]  {warning} finding(s){Style.RESET_ALL}  -- Investigate within 24 hours")
    print(f"  {Fore.GREEN}[INFO]     {info} finding(s){Style.RESET_ALL}  -- Review and close if verified")

    if caller_counts:
        print(f"\n{Fore.CYAN}{Style.BRIGHT}{'='*66}")
        print("  TOP SUSPICIOUS CALLERS")
        print(f"{'='*66}{Style.RESET_ALL}")
        for rank, (caller, count) in enumerate(caller_counts.most_common(5), start=1):
            flag = f"  {Fore.RED}[!]{Style.RESET_ALL}" if count >= 2 else ""
            print(f"  {rank}. {caller:<45} --> {count} event(s){flag}")

    # Show MITRE techniques covered in findings
    mitre_seen = set(f["mitre"] for f in findings)
    if mitre_seen:
        print(f"\n{Fore.CYAN}{Style.BRIGHT}{'='*66}")
        print("  MITRE ATT&CK TECHNIQUES OBSERVED")
        print(f"{'='*66}{Style.RESET_ALL}")
        for technique in sorted(mitre_seen):
            # Find the name for this technique ID
            name = next((f["mitre_name"] for f in findings if f["mitre"] == technique), "")
            print(f"  {Fore.MAGENTA}{technique}{Style.RESET_ALL}  {name}")


# ==============================================================================
#  EXPORT FUNCTIONS
# ==============================================================================

def export_json(findings: list[dict], total_events: int, args: argparse.Namespace) -> str:
    """
    Export all findings to a structured JSON file.
    Structure is designed for easy ingestion into SIEM platforms
    (Microsoft Sentinel, Splunk, Elastic) via their JSON/HTTP inputs.
    """
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    filename  = f"findings_{timestamp}.json"

    output = {
        "report_metadata": {
            "tool":           "Azure Activity Log Suspicious Behavior Analyzer",
            "version":        "1.0.0",
            "generated_at":   datetime.now(timezone.utc).isoformat(),
            "mode":           "mock" if args.mock else "live",
            "subscription_id": getattr(args, "subscription_id", "mock-subscription"),
            "lookback_days":  args.days,
            "total_events_scanned": total_events,
            "total_findings": len(findings),
        },
        "severity_counts": {
            "CRITICAL": sum(1 for f in findings if f["severity"] == "CRITICAL"),
            "WARNING":  sum(1 for f in findings if f["severity"] == "WARNING"),
            "INFO":     sum(1 for f in findings if f["severity"] == "INFO"),
        },
        "findings": findings,
    }

    with open(filename, "w", encoding="utf-8") as fp:
        json.dump(output, fp, indent=2, default=str)

    return filename


def export_html(findings: list[dict], total_events: int, args: argparse.Namespace) -> str:
    """
    Generate a self-contained HTML investigation report.
    The report is styled inline so it renders correctly when emailed
    or attached to ticketing systems like ServiceNow or JIRA.
    """
    timestamp_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    filename      = f"report_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}.html"

    # Severity badge colors (HTML/CSS)
    severity_colors = {
        "CRITICAL": "#dc3545",   # Bootstrap danger red
        "WARNING":  "#ffc107",   # Bootstrap warning amber
        "INFO":     "#28a745",   # Bootstrap success green
    }

    # Build the HTML rows for each finding
    rows_html = ""
    for f in findings:
        color  = severity_colors.get(f["severity"], "#6c757d")
        ts     = format_timestamp(f["timestamp"])
        off    = " ⚠ OFF-HOURS" if f["off_hours"] else ""
        rows_html += f"""
        <tr>
          <td style="color:{color};font-weight:bold;">{f['severity']}{off}</td>
          <td>{ts}</td>
          <td style="font-size:0.85em;">{f['operation']}</td>
          <td>{f['caller']}</td>
          <td style="color:{color};font-size:0.85em;">{f['mitre']}</td>
          <td style="font-size:0.85em;">{f['description']}</td>
        </tr>"""

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>Azure Activity Log Analysis Report</title>
  <style>
    body      {{ font-family: 'Segoe UI', Tahoma, sans-serif; background:#1a1a2e; color:#eee; margin:30px; }}
    h1        {{ color:#00d4ff; border-bottom:2px solid #00d4ff; padding-bottom:10px; }}
    h2        {{ color:#adb5bd; margin-top:30px; }}
    .meta     {{ background:#16213e; padding:15px; border-radius:8px; margin-bottom:20px; }}
    .meta span{{ color:#00d4ff; font-weight:bold; }}
    table     {{ width:100%; border-collapse:collapse; background:#16213e; border-radius:8px; overflow:hidden; }}
    th        {{ background:#0f3460; color:#00d4ff; padding:12px 8px; text-align:left; font-size:0.9em; }}
    td        {{ padding:10px 8px; border-bottom:1px solid #2d2d44; font-size:0.88em; }}
    tr:hover  {{ background:#1e2a45; }}
    .badge    {{ display:inline-block; padding:3px 10px; border-radius:12px; font-size:0.8em; font-weight:bold; }}
    footer    {{ margin-top:40px; color:#6c757d; font-size:0.85em; }}
  </style>
</head>
<body>
  <h1>🔍 Azure Activity Log — Suspicious Behavior Report</h1>
  <div class="meta">
    <p><span>Generated:</span> {timestamp_str}</p>
    <p><span>Mode:</span> {'MOCK (Demo)' if args.mock else 'LIVE'}</p>
    <p><span>Lookback:</span> {args.days} days</p>
    <p><span>Events Scanned:</span> {total_events}</p>
    <p><span>Flagged Findings:</span> {len(findings)}</p>
  </div>
  <h2>Findings Timeline</h2>
  <table>
    <thead>
      <tr>
        <th>Severity</th>
        <th>Timestamp (UTC)</th>
        <th>Operation</th>
        <th>Caller</th>
        <th>MITRE</th>
        <th>Description</th>
      </tr>
    </thead>
    <tbody>
      {rows_html}
    </tbody>
  </table>
  <footer>
    <p>CyberZag Security Portfolio — Lab 03 | Azure Activity Log Analyzer v1.0.0</p>
    <p>MITRE ATT&CK coverage: T1562.001, T1562.007, T1078.004, T1485, T1552.001</p>
  </footer>
</body>
</html>"""

    with open(filename, "w", encoding="utf-8") as fp:
        fp.write(html)

    return filename


# ==============================================================================
#  AZURE LIVE MODE — Fetch real Activity Logs via SDK
# ==============================================================================

def fetch_azure_activity_logs(subscription_id: str, days: int, resource_group: str = None) -> list[dict]:
    """
    Connect to Azure Monitor API and retrieve Activity Log events.

    Uses DefaultAzureCredential which tries (in order):
      1. EnvironmentCredential (AZURE_CLIENT_ID / AZURE_TENANT_ID / AZURE_CLIENT_SECRET)
      2. AzureCliCredential    (az login session)
      3. ManagedIdentityCredential (when running inside Azure)

    The API supports OData $filter syntax for server-side filtering.
    We filter by eventTimestamp to restrict the query window.
    """
    if not AZURE_AVAILABLE:
        print(f"{Fore.RED}[ERROR] Azure SDK not installed.")
        print(f"        Run: pip install azure-mgmt-monitor azure-identity{Style.RESET_ALL}")
        sys.exit(1)

    print(f"{Fore.CYAN}[*] Authenticating to Azure using DefaultAzureCredential...{Style.RESET_ALL}")

    # DefaultAzureCredential handles all auth scenarios automatically
    credential = DefaultAzureCredential()
    client     = MonitorManagementClient(credential, subscription_id)

    # Calculate the time window for the query
    end_time   = datetime.now(timezone.utc)
    start_time = end_time - timedelta(days=days)

    # Build the OData filter string — this is the format Azure Monitor API expects
    # Including resource group filter if specified (narrows scope for faster queries)
    filter_str = (
        f"eventTimestamp ge '{start_time.isoformat()}' "
        f"and eventTimestamp le '{end_time.isoformat()}'"
    )
    if resource_group:
        filter_str += f" and resourceGroupName eq '{resource_group}'"

    print(f"{Fore.CYAN}[*] Querying Activity Logs: last {days} days...{Style.RESET_ALL}")

    events   = []
    raw_logs = client.activity_logs.list(filter=filter_str)

    for log_entry in raw_logs:
        # Normalize the SDK object into our standard dict format
        # The SDK returns EventData objects; we extract only what we need
        events.append({
            "timestamp":      log_entry.event_timestamp.isoformat() if log_entry.event_timestamp else "",
            "operation_name": log_entry.operation_name.value if log_entry.operation_name else "",
            "caller":         log_entry.caller or "UNKNOWN",
            "status":         log_entry.status.value if log_entry.status else "",
            "resource_id":    log_entry.resource_id or "",
            "resource_group": log_entry.resource_group_name or "",
            "subscription_id": subscription_id,
            "correlation_id": log_entry.correlation_id or "",
            "ip_address":     (log_entry.http_request.client_ip_address
                               if log_entry.http_request else "N/A"),
        })

    print(f"{Fore.GREEN}[+] Retrieved {len(events)} activity log events{Style.RESET_ALL}")
    return events


# ==============================================================================
#  ARGUMENT PARSER
# ==============================================================================

def build_argument_parser() -> argparse.ArgumentParser:
    """
    Define CLI arguments for the analyzer.
    Supports both mock/demo mode and live Azure connectivity.
    """
    parser = argparse.ArgumentParser(
        description="Azure Activity Log Suspicious Behavior Analyzer — CyberZag Lab 03",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  Demo mode (no Azure required):
    python activity_log_analyzer.py --mock

  Live subscription, last 7 days:
    python activity_log_analyzer.py --subscription-id <ID>

  Live, last 30 days, specific resource group:
    python activity_log_analyzer.py --subscription-id <ID> --days 30 --resource-group prod-rg

  Suppress exports (console only):
    python activity_log_analyzer.py --mock --no-export
        """,
    )

    parser.add_argument(
        "--mock",
        action="store_true",
        help="Run in demo mode with pre-loaded sample data (no Azure connection needed)",
    )
    parser.add_argument(
        "--subscription-id",
        metavar="SUBSCRIPTION_ID",
        help="Azure Subscription ID to analyze (required for live mode)",
    )
    parser.add_argument(
        "--resource-group",
        metavar="RESOURCE_GROUP",
        default=None,
        help="Limit analysis to a specific resource group (optional)",
    )
    parser.add_argument(
        "--days",
        type=int,
        default=7,
        help="Number of days to look back in Activity Logs (default: 7, max: 90)",
    )
    parser.add_argument(
        "--no-export",
        action="store_true",
        help="Skip JSON and HTML export; print to console only",
    )

    return parser


# ==============================================================================
#  MAIN ENTRY POINT
# ==============================================================================

def main():
    """
    Main orchestration function.
    1. Parse arguments
    2. Fetch events (mock or live Azure)
    3. Run detection engine
    4. Display findings
    5. Print summary
    6. Export reports
    """
    parser = build_argument_parser()
    args   = parser.parse_args()

    print_banner()

    # Validate arguments — need either --mock or --subscription-id
    if not args.mock and not args.subscription_id:
        print(f"{Fore.RED}[ERROR] You must provide --subscription-id for live mode, or use --mock for demo mode.{Style.RESET_ALL}")
        print(f"  Example: python activity_log_analyzer.py --mock")
        print(f"  Example: python activity_log_analyzer.py --subscription-id <YOUR_SUBSCRIPTION_ID>")
        sys.exit(1)

    # Enforce Azure's 90-day retention limit
    if args.days > 90:
        print(f"{Fore.YELLOW}[WARN] Azure Activity Logs are only retained for 90 days. Capping at 90.{Style.RESET_ALL}")
        args.days = 90

    # --- Step 1: Fetch Events ---
    if args.mock:
        print(f"{Fore.CYAN}[*] Mode          : {Fore.YELLOW}MOCK (Demo Data){Style.RESET_ALL}")
        print(f"{Fore.CYAN}[*] Lookback      : {args.days} days{Style.RESET_ALL}")
        print(f"{Fore.CYAN}[*] Total Events  : {len(MOCK_EVENTS)} mock events loaded{Style.RESET_ALL}")
        events = MOCK_EVENTS
    else:
        print(f"{Fore.CYAN}[*] Mode          : LIVE{Style.RESET_ALL}")
        print(f"{Fore.CYAN}[*] Subscription  : {args.subscription_id}{Style.RESET_ALL}")
        print(f"{Fore.CYAN}[*] Lookback      : {args.days} days{Style.RESET_ALL}")
        if args.resource_group:
            print(f"{Fore.CYAN}[*] Resource Group: {args.resource_group}{Style.RESET_ALL}")
        events = fetch_azure_activity_logs(
            subscription_id=args.subscription_id,
            days=args.days,
            resource_group=args.resource_group,
        )

    total_events = len(events)

    # --- Step 2: Run Detection Engine ---
    print(f"\n{Fore.CYAN}[*] Running detection engine against {total_events} events...{Style.RESET_ALL}")
    findings = analyze_events(events)
    print(f"{Fore.CYAN}[*] Detection complete — {len(findings)} suspicious event(s) identified{Style.RESET_ALL}")

    # --- Step 3: Display Findings ---
    print_findings(findings)

    # --- Step 4: Summary Dashboard ---
    print_summary(findings, total_events)

    # --- Step 5: Export Reports ---
    if not args.no_export and findings:
        print(f"\n{Fore.CYAN}{'='*66}{Style.RESET_ALL}")
        json_file = export_json(findings, total_events, args)
        html_file = export_html(findings, total_events, args)
        print(f"{Fore.GREEN}[+] JSON findings exported --> {json_file}{Style.RESET_ALL}")
        print(f"{Fore.GREEN}[+] HTML report saved      --> {html_file}{Style.RESET_ALL}")
    elif args.no_export:
        print(f"\n{Fore.YELLOW}[*] Export skipped (--no-export flag set){Style.RESET_ALL}")
    else:
        print(f"\n{Fore.GREEN}[+] No findings to export.{Style.RESET_ALL}")

    print(f"\n{Fore.CYAN}[*] Analysis complete. Stay secure.{Style.RESET_ALL}\n")

    # Return exit code based on findings:
    # 0 = clean, 1 = warnings only, 2 = critical findings (useful for CI/CD pipelines)
    has_critical = any(f["severity"] == "CRITICAL" for f in findings)
    has_warning  = any(f["severity"] == "WARNING" for f in findings)
    if has_critical:
        sys.exit(2)
    elif has_warning:
        sys.exit(1)
    else:
        sys.exit(0)


if __name__ == "__main__":
    main()

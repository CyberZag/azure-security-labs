#!/usr/bin/env python3
"""Entra ID Security Auditor — educational identity-security lab.

Use --mock for a safe portfolio demonstration. Real Graph API access requires
credentials supplied at runtime; this script does not store credentials.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

GRAPH_URL = "https://graph.microsoft.com/v1.0"
STALE_DAYS = 90
HIGH_RISK_PERMISSIONS = {
    "Directory.ReadWrite.All",
    "RoleManagement.ReadWrite.Directory",
    "Application.ReadWrite.All",
    "User.ReadWrite.All",
}


def mock_data() -> dict[str, Any]:
    """Return fictional data for a no-credentials demonstration."""
    now = datetime.now(timezone.utc)
    return {
        "users": [
            {"displayName": "Alex Morgan", "userPrincipalName": "alex.morgan@contoso.com", "userType": "Member", "mfaRegistered": False, "lastSignIn": (now - timedelta(days=125)).isoformat()},
            {"displayName": "Jordan Lee", "userPrincipalName": "jordan.lee@contoso.com", "userType": "Member", "mfaRegistered": True, "lastSignIn": (now - timedelta(days=4)).isoformat()},
            {"displayName": "Vendor Guest", "userPrincipalName": "vendor.guest_partner.com#EXT#@contoso.com", "userType": "Guest", "mfaRegistered": True, "lastSignIn": (now - timedelta(days=40)).isoformat()},
        ],
        "globalAdmins": ["admin@contoso.com"],
        "servicePrincipals": [
            {"displayName": "Legacy Sync App", "permissions": ["Directory.ReadWrite.All", "User.Read.All"]}
        ],
    }


def graph_headers(tenant_id: str, client_id: str, client_secret: str) -> dict[str, str]:
    """Obtain a Microsoft Graph token with client-credentials authentication."""
    try:
        import requests
    except ImportError as exc:
        raise RuntimeError("Install requests before using live Graph mode: pip install requests") from exc

    token_url = f"https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/token"
    response = requests.post(
        token_url,
        data={
            "grant_type": "client_credentials",
            "client_id": client_id,
            "client_secret": client_secret,
            "scope": "https://graph.microsoft.com/.default",
        },
        timeout=30,
    )
    response.raise_for_status()
    return {"Authorization": f"Bearer {response.json()['access_token']}"}


def fetch_live_data(tenant_id: str, client_id: str, client_secret: str) -> dict[str, Any]:
    """Fetch a small set of authorized Graph objects for defensive review."""
    try:
        import requests
    except ImportError as exc:
        raise RuntimeError("Install requests before using live Graph mode: pip install requests") from exc

    headers = graph_headers(tenant_id, client_id, client_secret)
    response = requests.get(
        f"{GRAPH_URL}/users?$select=displayName,userPrincipalName,userType,signInActivity",
        headers=headers,
        timeout=30,
    )
    response.raise_for_status()
    users = []
    for user in response.json().get("value", []):
        activity = user.get("signInActivity") or {}
        users.append({
            "displayName": user.get("displayName", "Unknown"),
            "userPrincipalName": user.get("userPrincipalName", "Unknown"),
            "userType": user.get("userType", "Member"),
            "mfaRegistered": None,
            "lastSignIn": activity.get("lastSignInDateTime"),
        })
    return {"users": users, "globalAdmins": [], "servicePrincipals": []}


def parse_time(value: str | None) -> datetime | None:
    if not value:
        return None
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def assess(data: dict[str, Any]) -> list[dict[str, str]]:
    """Create concise, reviewable findings from the collected identity data."""
    findings: list[dict[str, str]] = []
    cutoff = datetime.now(timezone.utc) - timedelta(days=STALE_DAYS)
    for user in data["users"]:
        name = user["userPrincipalName"]
        if user.get("mfaRegistered") is False:
            findings.append({"severity": "high", "category": "MFA", "subject": name, "message": "MFA is not registered; validate need and enroll the account."})
        last_sign_in = parse_time(user.get("lastSignIn"))
        if last_sign_in and last_sign_in < cutoff:
            findings.append({"severity": "medium", "category": "Stale account", "subject": name, "message": f"No sign-in for more than {STALE_DAYS} days; review or disable the account."})
        if user.get("userType") == "Guest":
            findings.append({"severity": "medium", "category": "Guest account", "subject": name, "message": "Review external access, sponsorship, and expiration."})
    for admin in data["globalAdmins"]:
        findings.append({"severity": "high", "category": "Privileged role", "subject": admin, "message": "Global Administrator assignment requires periodic access review."})
    for app in data["servicePrincipals"]:
        risky = sorted(set(app.get("permissions", [])) & HIGH_RISK_PERMISSIONS)
        if risky:
            findings.append({"severity": "high", "category": "Service principal", "subject": app["displayName"], "message": "High-privilege permissions: " + ", ".join(risky)})
    return findings


def main() -> int:
    parser = argparse.ArgumentParser(description="Review Entra ID data for common identity-security risks.")
    parser.add_argument("--mock", action="store_true", help="Use fictional data; no credentials or network calls.")
    parser.add_argument("--tenant-id", help="Entra tenant ID for authorized live mode.")
    parser.add_argument("--client-id", help="App registration client ID for authorized live mode.")
    parser.add_argument("--client-secret", help="App registration client secret for authorized live mode.")
    parser.add_argument("--output", type=Path, help="Optional JSON report path.")
    args = parser.parse_args()

    if args.mock:
        data = mock_data()
    elif all((args.tenant_id, args.client_id, args.client_secret)):
        data = fetch_live_data(args.tenant_id, args.client_id, args.client_secret)
    else:
        parser.error("Use --mock or supply --tenant-id, --client-id, and --client-secret for authorized live mode.")

    findings = assess(data)
    report = {"generatedAt": datetime.now(timezone.utc).isoformat(), "findingCount": len(findings), "findings": findings}
    print(json.dumps(report, indent=2))
    if args.output:
        args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(f"Saved report to {args.output}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

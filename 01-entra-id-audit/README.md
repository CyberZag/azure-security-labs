# Lab 01 — Entra ID Security Auditor

A Python learning project that reviews Microsoft Entra ID (Azure AD) identity data for common security risks. It supports a self-contained mock mode so the lab can be demonstrated without Azure credentials.

## What it checks

- User accounts without MFA registration
- Stale accounts that have not signed in for 90 days
- Guest accounts that need review
- Global Administrator role assignments
- Service principals with high-privilege Microsoft Graph permissions

## Skills demonstrated

- Microsoft Entra ID and Microsoft Graph API concepts
- Identity and access management (IAM) review
- Python CLI development and JSON reporting
- Risk-oriented findings mapped to common security operations work

## Run locally

```bash
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate
pip install requests
python entra_id_auditor.py --mock
```

Save the mock assessment as JSON:

```bash
python entra_id_auditor.py --mock --output report.json
```

## Optional: run against Microsoft Graph

Create an Entra ID app registration with the least privileges needed for the endpoints you use. Do not commit a tenant ID, client ID, client secret, or access token to this repository.

```bash
python entra_id_auditor.py \
  --tenant-id "<TENANT_ID>" \
  --client-id "<CLIENT_ID>" \
  --client-secret "<CLIENT_SECRET>"
```

For a real deployment, add pagination, secure secret storage, error handling appropriate to your environment, and a review process for every finding.

## Responsible-use note

The mock dataset uses fictional `contoso.com` identities. This lab is intended for authorized learning and defensive identity-security review only.

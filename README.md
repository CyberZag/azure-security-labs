# Azure Security Labs

## Objective

Python and KQL labs for Microsoft Entra ID and Azure security: privileged-access review, Sentinel detections, and activity-log analysis. They run in mock mode against a fictional tenant (contoso.com).

## Prerequisites

Reader on the subscription and Security Reader in Entra ID for a live run; mock mode needs no Azure access.

Lab 01 mock mode is standard-library Python. Its live mode needs the `requests` package and an app registration client ID and secret. Lab 03 mock mode is standard-library Python, and uses `colorama` for console color when that package is installed. Lab 03 live mode needs `azure-identity` and `azure-mgmt-monitor`, and the `dict | None` annotations in that script require Python 3.10 or later. Lab 02 is a KQL file.

## Labs

| # | Lab | Tools | MITRE techniques in the lab |
|---|-----|-------|-----------------------------|
| 01 | [Entra ID security auditor](./01-entra-id-audit/) | Python, Microsoft Graph | None assigned by the script |
| 02 | [Sentinel detection rules](./02-sentinel-detection-rules/) | KQL, Microsoft Sentinel | T1078, T1098, T1110, T1136, T1485, T1530, T1621 |
| 03 | [Activity log analyzer](./03-activity-log-analyzer/) | Python, Azure Monitor Activity Log | T1078.004, T1485, T1552.001, T1562.001, T1562.007 |

### 01 — Entra ID security auditor

`01-entra-id-audit/entra_id_auditor.py` reviews an identity dataset and writes JSON to stdout (`generatedAt`, `findingCount`, and `findings`). `--output` writes the same document to a file.

Each finding has `severity`, `category`, `subject`, and `message`. The assessment flags:

- a user whose `mfaRegistered` value is false (high, category MFA)
- a user whose last sign-in is more than 90 days ago (medium, category Stale account)
- a user whose `userType` is Guest (medium, category Guest account)
- each Global Administrator in the input (high, category Privileged role)
- a service principal that holds any of `Directory.ReadWrite.All`, `RoleManagement.ReadWrite.Directory`, `Application.ReadWrite.All`, or `User.ReadWrite.All` (high, category Service principal)

`--mock` loads fictional contoso.com records locally. The records are Alex Morgan (`alex.morgan@contoso.com`, member, MFA not registered, last sign-in 125 days ago), Jordan Lee (`jordan.lee@contoso.com`, member, MFA registered, last sign-in 4 days ago), Vendor Guest (`vendor.guest_partner.com#EXT#@contoso.com`), Global Administrator `admin@contoso.com`, and service principal Legacy Sync App (`Directory.ReadWrite.All`, `User.Read.All`).

Live mode requires `--tenant-id`, `--client-id`, and `--client-secret`. It requests a client-credentials token for `https://graph.microsoft.com/.default` and calls `GET /v1.0/users` with `displayName`, `userPrincipalName`, `userType`, and `signInActivity`. Returned users keep `mfaRegistered` null, and the Global Administrator and service principal lists are empty. Stale-account and guest findings still follow from those user fields.

```bash
python 01-entra-id-audit/entra_id_auditor.py --mock
python 01-entra-id-audit/entra_id_auditor.py --mock --output report.json
```

### 02 — Sentinel detection rules

`02-sentinel-detection-rules/detection_rules.kql` holds eight self-contained KQL examples for Microsoft Sentinel scheduled analytics rules. Copy one query into an analytics rule and change the `let` thresholds at the top of that query. This repository stores the KQL only.

The technique column is the `MitreTechnique` value the query emits. File headers also name T1110.001, T1078.004, T1098.003, and T1136.003.

| Rule | Technique emitted | Severity emitted | Table |
|------|-------------------|------------------|-------|
| Brute Force Login Detection | T1110 | High | SigninLogs |
| Impossible Travel Detection | T1078.004 | High | SigninLogs |
| Mass File Deletion — Potential Ransomware Precursor | T1485 | High | OfficeActivity |
| Privileged Role Assignment Detected | T1098.003 | Medium | AuditLogs |
| After-Hours Login Detection | T1078 | Low, or Medium when the user principal name contains `admin`, `devops`, or `svc` | SigninLogs |
| New Service Principal Created | T1136.003 | Medium when the creator is in the authorized list; High otherwise | AuditLogs |
| Azure Storage Public Blob Access Anomaly | T1530 | High | StorageBlobLogs |
| MFA Fatigue Attack Detected | T1621 | High | SigninLogs |

Rule 6's example authorized creators are `devops-pipeline@contoso.com`, `terraform-automation@contoso.com`, and `it-admin@contoso.com`.

### 03 — Activity log analyzer

`03-activity-log-analyzer/activity_log_analyzer.py` matches Activity Log operation names, prints the matches, and, when findings exist, writes `findings_<UTC timestamp>.json` and `report_<UTC timestamp>.html`. `--no-export` skips both files. The process exits 2 when any finding is CRITICAL, 1 when the highest severity is WARNING, and 0 otherwise.

The first matching rule wins. A WARNING whose timestamp is Saturday or Sunday, or outside 06:00–20:00 UTC, is raised to CRITICAL and its description gains ` [ESCALATED: off-hours activity]`. That check parses timestamps in the form `YYYY-MM-DDTHH:MM:SSZ`, which is the form used by the mock events.

| Operation matched | Starting severity | Technique |
|-------------------|-------------------|-----------|
| `Microsoft.Authorization/roleAssignments/write` | CRITICAL | T1078.004 |
| `Microsoft.Authorization/roleAssignments/delete` | WARNING | T1078.004 |
| `Microsoft.Resources/resourceGroups/delete` | CRITICAL | T1485 |
| `Microsoft.Storage/storageAccounts/delete` | CRITICAL | T1485 |
| `Microsoft.KeyVault/vaults/delete` | CRITICAL | T1485 |
| `Microsoft.Compute/virtualMachines/delete` | INFO | T1485 |
| `Microsoft.Compute/disks/delete` | WARNING | T1485 |
| `Microsoft.Insights/diagnosticSettings/delete` | CRITICAL | T1562.001 |
| `Microsoft.Insights/diagnosticSettings/write` | WARNING | T1562.001 |
| `Microsoft.Authorization/policyAssignments/delete` | WARNING | T1562.001 |
| `Microsoft.Authorization/policyDefinitions/delete` | WARNING | T1562.001 |
| `Microsoft.Network/networkSecurityGroups/securityRules/write` | WARNING | T1562.007 |
| `Microsoft.Network/networkSecurityGroups/delete` | CRITICAL | T1562.007 |
| `Microsoft.Network/azureFirewalls/delete` | CRITICAL | T1562.007 |
| `Microsoft.KeyVault/vaults/secrets/read` | WARNING | T1552.001 |
| `Microsoft.KeyVault/vaults/write` | INFO | T1552.001 |

`--mock` uses the events in `MOCK_EVENTS`. Callers are on `contoso.onmicrosoft.com`. Those events are role assignment write, diagnostic settings delete, resource group delete, NSG security-rule write, policy assignment delete, Key Vault secret read, virtual machine delete, storage account delete, virtual machine start, and site write. Virtual machine start and site write match no rule. The other rules in the table have no mock event.

Live mode requires `--subscription-id`. It uses `DefaultAzureCredential` and `MonitorManagementClient.activity_logs.list`, filtered on `eventTimestamp` for `--days` (default 7). A lookback above 90 days is capped at 90. `--resource-group` adds `resourceGroupName` to the filter.

```bash
python 03-activity-log-analyzer/activity_log_analyzer.py --mock
python 03-activity-log-analyzer/activity_log_analyzer.py --subscription-id <SUBSCRIPTION_ID> --days 7
```

## License

MIT. See [LICENSE](LICENSE).

## Authorship

Documentation was drafted with AI-assisted tooling and is validated in my lab.

# 🔍 Lab 03 — Azure Activity Log Suspicious Behavior Analyzer

![Azure](https://img.shields.io/badge/Azure-Activity%20Logs-0078D4?style=for-the-badge&logo=microsoftazure&logoColor=white)
![Python](https://img.shields.io/badge/Python-3.9%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE-T1562%20%7C%20T1078%20%7C%20T1485-red?style=for-the-badge)
![Difficulty](https://img.shields.io/badge/Difficulty-Intermediate-orange?style=for-the-badge)

---

## 🎯 Objective

Parse and analyze **Azure Activity Logs** to programmatically detect suspicious administrative actions using Python and the Azure SDK. This lab simulates how a **Security Operations Center (SOC) analyst or Incident Response (IR) engineer** would triage cloud activity during an active investigation or threat hunt.

By the end of this lab, you will be able to:
- Authenticate to Azure using service principals and managed identities
- Query the Azure Monitor Activity Log API for a configurable lookback window
- Detect high-risk operations: resource deletions, IAM role assignments, firewall modifications, Key Vault access, and policy changes
- Generate color-coded severity reports and export structured findings to JSON and HTML

---

## ✅ Prerequisites

| Requirement | Details |
|---|---|
| Azure Subscription | Free tier sufficient; contributor access on at least one Resource Group |
| Python | Version 3.9 or higher |
| Azure CLI | Installed and authenticated (`az login`) |
| Service Principal | With `Reader` + `Monitoring Reader` roles on the subscription |
| Python Libraries | `azure-mgmt-monitor`, `azure-identity`, `colorama`, `azure-mgmt-resource` |

### Install Dependencies

```bash
pip install azure-mgmt-monitor azure-identity azure-mgmt-resource colorama python-dateutil
```

### Required Azure Permissions (Minimum)

```
Microsoft.Insights/eventtypes/values/read      # Read activity log events
Microsoft.Authorization/roleAssignments/read   # Read RBAC assignments
```

---

## 🛠️ Tools & Technologies

| Tool | Purpose |
|---|---|
| **Python 3.9+** | Core scripting language |
| **azure-identity** | `DefaultAzureCredential` for seamless auth (CLI, SP, Managed Identity) |
| **azure-mgmt-monitor** | `MonitorManagementClient` — query Activity Log events via API |
| **colorama** | Cross-platform ANSI color codes for terminal severity output |
| **json** | Structured export of all findings for downstream SIEM ingestion |
| **HTML Report** | Human-readable investigation artifact |
| **MITRE ATT&CK** | Framework mapping for each detected threat category |

---

## 🏗️ Lab Architecture

```
+------------------------------------------------------------------+
|                       ANALYST WORKSTATION                        |
|                                                                  |
|  +------------------------------------------------------------+  |
|  |           activity_log_analyzer.py                        |  |
|  |                                                            |  |
|  |  +-----------------+    +------------------+              |  |
|  |  |  Auth Module    |    |   CLI Parser     |              |  |
|  |  |  (azure-        |    |   --days 7       |              |  |
|  |  |   identity)     |    |   --mock         |              |  |
|  |  +-------+---------+    +------------------+              |  |
|  |          |                                                 |  |
|  |  +-------+------------------------------------------+     |  |
|  |  |         Azure Monitor Client                      |     |  |
|  |  |   MonitorManagementClient.activity_logs.list()    |     |  |
|  |  +-------+------------------------------------------+     |  |
|  |          |                                                 |  |
|  |  +-------+------------------------------------------+     |  |
|  |  |          Detection Engine                         |     |  |
|  |  |  +------------+  +---------------+               |     |  |
|  |  |  | Resource   |  | IAM / RBAC    |               |     |  |
|  |  |  | Deletion   |  | Assignment    |               |     |  |
|  |  |  +------------+  +---------------+               |     |  |
|  |  |  +------------+  +---------------+               |     |  |
|  |  |  | Policy     |  |  Key Vault    |               |     |  |
|  |  |  | Changes    |  |  Access       |               |     |  |
|  |  |  +------------+  +---------------+               |     |  |
|  |  |  +------------+                                  |     |  |
|  |  |  | Firewall   |                                  |     |  |
|  |  |  | Rule Mod   |                                  |     |  |
|  |  |  +------------+                                  |     |  |
|  |  +-------+------------------------------------------+     |  |
|  |          |                                                 |  |
|  |  +-------+------------------------------------------+     |  |
|  |  |         Output Module                             |     |  |
|  |  |  +-----------+  +-----------+  +-----------+     |     |  |
|  |  |  | Console   |  | JSON      |  | HTML      |     |     |  |
|  |  |  | Colored   |  | Export    |  | Report    |     |     |  |
|  |  |  +-----------+  +-----------+  +-----------+     |     |  |
|  |  +--------------------------------------------------+     |  |
|  +------------------------------------------------------------+  |
+------------------------------------------------------------------+
                            |
            +---------------+-----------------+
            |          MICROSOFT AZURE         |
            |                                  |
            |  +---------------------------+   |
            |  |   Azure Monitor           |   |
            |  |   Activity Log API        |   |
            |  |   management.azure.com/   |   |
            |  |   subscriptions/.../      |   |
            |  |   providers/microsoft.    |   |
            |  |   insights/eventtypes/    |   |
            |  |   management/values       |   |
            |  +-------------+-------------+   |
            |                |                 |
            |  +-------------+-------------+   |
            |  |  Resource Groups /        |   |
            |  |  Subscriptions            |   |
            |  |  (All write events        |   |
            |  |   stored 90 days)         |   |
            |  +---------------------------+   |
            +----------------------------------+

  DATA FLOW:  Azure API --> SDK --> Parser --> Detector --> Reporter
```

---

## 🔴 MITRE ATT&CK Mapping

| Detection Category | MITRE Technique | Tactic | Description |
|---|---|---|---|
| Policy Deletion / Disable | **T1562.001** | Defense Evasion | Impair Defenses: Disable or Modify Tools |
| Role Assignment / Escalation | **T1078.004** | Privilege Escalation | Valid Accounts: Cloud Accounts |
| Resource / Storage Deletion | **T1485** | Impact | Data Destruction |
| Firewall Rule Modification | **T1562.007** | Defense Evasion | Impair Defenses: Disable or Modify Cloud Firewall |
| Key Vault Secret Access | **T1552.001** | Credential Access | Unsecured Credentials: Credentials In Files |

---

## 📋 Step-by-Step Instructions

### Step 1 — Clone and Set Up the Environment

```bash
# Navigate to the lab directory
cd azure-security-labs/03-activity-log-analyzer

# Create and activate a virtual environment (recommended)
python -m venv venv
.\venv\Scripts\Activate.ps1        # Windows PowerShell
# source venv/bin/activate          # Linux/macOS

# Install all required libraries
pip install azure-mgmt-monitor azure-identity azure-mgmt-resource colorama python-dateutil
```

### Step 2 — Configure Azure Authentication

The script uses `DefaultAzureCredential`, which automatically tries the following auth methods in order:
1. Environment variables (`AZURE_CLIENT_ID`, `AZURE_TENANT_ID`, `AZURE_CLIENT_SECRET`)
2. Azure CLI session (`az login`)
3. Managed Identity (when running inside Azure)

**Option A — Use Azure CLI (Quickest for Labs)**
```bash
az login
az account set --subscription "<YOUR_SUBSCRIPTION_ID>"
```

**Option B — Service Principal (Production / CI-CD)**
```powershell
# Create service principal with Monitoring Reader role
az ad sp create-for-rbac --name "activity-log-analyzer" `
  --role "Monitoring Reader" `
  --scopes /subscriptions/<YOUR_SUBSCRIPTION_ID>

# Set environment variables from the output
$env:AZURE_TENANT_ID       = "<tenant>"
$env:AZURE_CLIENT_ID       = "<appId>"
$env:AZURE_CLIENT_SECRET   = "<password>"
$env:AZURE_SUBSCRIPTION_ID = "<subscriptionId>"
```

### Step 3 — Run in Demo Mode (No Azure Required)

Use the `--mock` flag to see realistic sample output without connecting to Azure. Perfect for understanding the tool before live deployment.

```bash
python activity_log_analyzer.py --mock
```

### Step 4 — Run Against Live Azure Subscription

```bash
# Analyze the last 7 days (default)
python activity_log_analyzer.py --subscription-id <YOUR_SUBSCRIPTION_ID>

# Analyze the last 30 days
python activity_log_analyzer.py --subscription-id <YOUR_SUBSCRIPTION_ID> --days 30

# Filter to a specific resource group
python activity_log_analyzer.py --subscription-id <YOUR_SUBSCRIPTION_ID> \
  --resource-group "production-rg" --days 14
```

### Step 5 — Review Outputs

After execution, three artifacts are produced:

| Output | Location | Purpose |
|---|---|---|
| Console | Terminal | Color-coded real-time findings |
| JSON | `findings_<timestamp>.json` | Machine-readable; ingest into SIEM |
| HTML | `report_<timestamp>.html` | Shareable investigation report |

```bash
# Open the HTML report (Windows)
start report_20260812_162954.html
```

### Step 6 — Threat Hunt Scenarios

Use the following targeted commands to investigate specific threat scenarios:

```bash
# Scenario 1: Investigate potential data exfil / destruction
python activity_log_analyzer.py --mock --days 3
# Look for: CRITICAL [T1485] Resource Deletion events

# Scenario 2: Investigate privilege escalation
python activity_log_analyzer.py --subscription-id <ID> --days 7
# Look for: CRITICAL [T1078] Role Assignment events

# Scenario 3: Investigate defense evasion (policy tampering)
# Look for: WARNING [T1562] Policy/Firewall modification events
```

---

## 📚 Key Concepts Learned

### 1. Azure Activity Log Fundamentals

Azure Activity Logs capture **all control-plane operations** performed against resources in a subscription. Every `PUT`, `DELETE`, `POST`, and `PATCH` to the Azure Resource Manager (ARM) API is recorded with:
- **Caller identity** (UPN or Service Principal)
- **Timestamp** (UTC)
- **Operation name** (e.g., `Microsoft.Authorization/roleAssignments/write`)
- **HTTP status** (Succeeded, Failed, Started)
- **Resource ID** (full ARM path)
- **Client IP address** (when available)

Logs are retained for **90 days** at the subscription level by default. For long-term retention, they must be exported to a Log Analytics Workspace, Storage Account, or Event Hub.

### 2. High-Risk Operation Categories

| Category | ARM Namespace | Why It's Suspicious |
|---|---|---|
| Role Assignment | `Microsoft.Authorization/roleAssignments/write` | Privilege escalation; new admin access |
| Policy Delete | `Microsoft.Authorization/policyAssignments/delete` | Disabling guardrails before attack |
| NSG/Firewall Modify | `Microsoft.Network/networkSecurityGroups/write` | Opening attack paths |
| Key Vault Operations | `Microsoft.KeyVault/vaults/secrets/read` | Credential harvesting |
| Resource Group Delete | `Microsoft.Resources/resourceGroups/delete` | Large-scale data destruction |
| Diagnostic Settings Off | `Microsoft.Insights/diagnosticSettings/delete` | Covering tracks / killing logging |

### 3. DefaultAzureCredential Chain

The `azure-identity` library implements a **credential chain** — it tries multiple auth methods automatically. This allows the same script to work locally (via CLI) and in production (via Managed Identity) without code changes.

### 4. Event Correlation and Timeline Analysis

IR investigators don't look at events in isolation. The script builds a **chronological timeline** sorted by timestamp, allowing analysts to correlate:
- *Who* triggered actions (caller identity)
- *What sequence* of operations occurred (potential kill chain stages)
- *When* activity spiked (business hours vs. off-hours anomalies)

### 5. Structured Reporting for IR Handoff

The JSON export is structured for direct ingestion into:
- **Microsoft Sentinel** (custom analytics rules)
- **Splunk** (JSON input)
- **Elastic SIEM** (Elasticsearch ingest pipeline)

---

## 📊 Sample Output

```
+==================================================================+
|     AZURE ACTIVITY LOG -- SUSPICIOUS BEHAVIOR ANALYZER          |
|     CyberZag Security | Lab 03 | 2026-08-12 16:29:54            |
+==================================================================+

[*] Mode          : MOCK (Demo Data)
[*] Lookback      : 7 days
[*] Total Events  : 127 activity log entries fetched
[*] Analysis Start: 2026-08-12 16:29:54 UTC

------------------------------------------------------------------
  SUSPICIOUS FINDINGS -- 8 events flagged
------------------------------------------------------------------

[CRITICAL] 2026-08-11 02:13:44 UTC
  Operation : Microsoft.Authorization/roleAssignments/write
  Resource  : /subscriptions/.../resourceGroups/prod-rg
  Caller    : unknown-svc@contoso.onmicrosoft.com
  Status    : Succeeded
  MITRE     : T1078.004 -- Valid Accounts: Cloud Accounts
  Note      : Role assignment outside business hours (02:13 UTC)
------------------------------------------------------------------
[CRITICAL] 2026-08-11 02:47:19 UTC
  Operation : Microsoft.Insights/diagnosticSettings/delete
  Resource  : /subscriptions/.../resourceGroups/prod-rg/providers/...
  Caller    : unknown-svc@contoso.onmicrosoft.com
  Status    : Succeeded
  MITRE     : T1562.001 -- Impair Defenses: Disable or Modify Tools
  Note      : Diagnostic logging disabled -- possible track-covering
------------------------------------------------------------------
[CRITICAL] 2026-08-11 03:02:55 UTC
  Operation : Microsoft.Resources/resourceGroups/delete
  Resource  : /subscriptions/.../resourceGroups/backup-rg
  Caller    : unknown-svc@contoso.onmicrosoft.com
  Status    : Succeeded
  MITRE     : T1485 -- Data Destruction
  Note      : Resource group deletion -- HIGH IMPACT
------------------------------------------------------------------
[WARNING]  2026-08-10 14:32:01 UTC
  Operation : Microsoft.Network/networkSecurityGroups/securityRules/write
  Resource  : /subscriptions/.../resourceGroups/infra-rg/providers/...
  Caller    : dev-admin@contoso.onmicrosoft.com
  Status    : Succeeded
  MITRE     : T1562.007 -- Impair Defenses: Disable or Modify Cloud Firewall
  Note      : Firewall rule modification by non-network admin
------------------------------------------------------------------
[WARNING]  2026-08-09 11:18:30 UTC
  Operation : Microsoft.Authorization/policyAssignments/delete
  Resource  : /subscriptions/.../providers/Microsoft.Authorization/...
  Caller    : policy-svc@contoso.onmicrosoft.com
  Status    : Succeeded
  MITRE     : T1562.001 -- Impair Defenses: Disable or Modify Tools
  Note      : Azure Policy assignment deleted
------------------------------------------------------------------
[WARNING]  2026-08-10 08:55:14 UTC
  Operation : Microsoft.KeyVault/vaults/secrets/read
  Resource  : /subscriptions/.../resourceGroups/prod-rg/providers/...
  Caller    : app-service-prod@contoso.onmicrosoft.com
  Status    : Succeeded
  MITRE     : T1552.001 -- Credentials In Files
  Note      : Key Vault secret access -- verify this principal
------------------------------------------------------------------
[INFO]     2026-08-08 09:00:12 UTC
  Operation : Microsoft.Compute/virtualMachines/delete
  Resource  : /subscriptions/.../resourceGroups/dev-rg/providers/...
  Caller    : dev-ops@contoso.onmicrosoft.com
  Status    : Succeeded
  MITRE     : T1485 -- Data Destruction
  Note      : VM deletion -- verify if authorized
------------------------------------------------------------------

------------------------------------------------------------------
  SEVERITY SUMMARY
------------------------------------------------------------------
  [CRITICAL] 3 findings  >>>>>>>>>>>>>>>>>>>>>>>> IMMEDIATE ACTION
  [WARNING]  3 findings  >>>>>>>>>>>>>  24-hour review
  [INFO]     1 finding   >>>>>>>                close if verified

------------------------------------------------------------------
  TOP SUSPICIOUS CALLERS
------------------------------------------------------------------
  1. unknown-svc@contoso.onmicrosoft.com  -->  3 flagged events [!]
  2. dev-admin@contoso.onmicrosoft.com    -->  1 flagged event
  3. policy-svc@contoso.onmicrosoft.com  -->  1 flagged event

[+] Findings exported --> findings_20260812_162954.json
[+] HTML report saved --> report_20260812_162954.html
```

> **Color key (terminal):** RED = CRITICAL | YELLOW = WARNING | GREEN = INFO/Success

---

## 🌐 Real-World Application

### How IR Teams Use Azure Activity Logs

During a cloud incident response engagement, Activity Logs are among the **first artifacts** an IR team pulls. Here is how they map to real-world investigation phases:

**Phase 1 — Initial Triage (0 to 2 hours)**

The IR team receives an alert. They immediately pull the last 24-72 hours of Activity Logs, filtering by the suspected compromised identity. This script automates what would otherwise take 30-60 minutes of manual portal navigation.

**Phase 2 — Threat Actor Timeline Reconstruction**

The `--days` flag allows investigators to expand the window. Finding the *first* suspicious action often reveals the initial access vector. In the sample output above, the `unknown-svc` account performed a privilege escalation at 02:13 UTC, followed by disabling diagnostic logging 34 minutes later, then deleted a resource group 15 minutes after that — a textbook **three-stage attack sequence**.

**Phase 3 — Evidence Collection and Preservation**

The JSON export creates an **evidence artifact** that can be timestamped, hashed, and handed to legal or compliance teams. The HTML report is attached to ticketing systems (ServiceNow, JIRA) for stakeholder communication.

**Phase 4 — Detection Rule Development**

Findings from this script feed directly into **Microsoft Sentinel KQL rules** or **Microsoft Defender for Cloud** custom alerts to prevent recurrence.

### Real Case Context

In the **SolarWinds supply chain attack (2020)**, threat actors used compromised service accounts to modify Azure AD settings and elevate privileges — activity that would appear in Azure Activity Logs. Organizations with proper Activity Log monitoring detected anomalous role assignments significantly faster than those without.

---

## 📖 References

- [Azure Monitor Activity Log Documentation](https://learn.microsoft.com/en-us/azure/azure-monitor/essentials/activity-log)
- [azure-mgmt-monitor Python SDK](https://learn.microsoft.com/en-us/python/api/azure-mgmt-monitor/)
- [azure-identity DefaultAzureCredential](https://learn.microsoft.com/en-us/python/api/azure-identity/azure.identity.defaultazurecredential)
- [MITRE ATT&CK T1562 — Impair Defenses](https://attack.mitre.org/techniques/T1562/)
- [MITRE ATT&CK T1078 — Valid Accounts](https://attack.mitre.org/techniques/T1078/)
- [MITRE ATT&CK T1485 — Data Destruction](https://attack.mitre.org/techniques/T1485/)
- [Azure Activity Log Retention Policy](https://learn.microsoft.com/en-us/azure/azure-monitor/essentials/activity-log#retention-policy)
- [Microsoft Sentinel — Azure Activity Connector](https://learn.microsoft.com/en-us/azure/sentinel/data-connectors/azure-activity)
- [NIST SP 800-61 — Computer Security Incident Handling Guide](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-61r2.pdf)

---

*Lab 03 | CyberZag Security Portfolio | Azure Cloud Security Series*
*Author: CyberZag | Last Updated: 2026-08-12*

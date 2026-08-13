# 🛡️ Lab 02 — Azure Sentinel Custom KQL Detection Rules

![Azure Sentinel](https://img.shields.io/badge/Azure-Sentinel-0078D4?style=for-the-badge&logo=microsoftazure&logoColor=white)
![KQL](https://img.shields.io/badge/KQL-Kusto_Query_Language-00B4D8?style=for-the-badge)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE-ATT%26CK_Mapped-red?style=for-the-badge)
![Difficulty](https://img.shields.io/badge/Difficulty-Intermediate-orange?style=for-the-badge)

---

## 🎯 Objective

Design, write, and deploy **8 production-quality KQL detection rules** in Microsoft Sentinel to identify active threats across an Azure environment. Each rule targets a specific attacker technique mapped to the MITRE ATT&CK framework — covering brute force attacks, ransomware precursors, identity-based threats, MFA fatigue, and data exfiltration signals.

By the end of this lab, you will understand how a Security Operations Center (SOC) engineer translates threat intelligence into actionable Sentinel analytics rules that automatically generate alerts and incidents.

---

## 📋 Prerequisites

| Requirement | Details |
|---|---|
| Azure Subscription | Free trial or Pay-As-You-Go |
| Microsoft Sentinel | Enabled on a Log Analytics Workspace |
| Azure AD / Entra ID | Connected as a data connector in Sentinel |
| Log Analytics Workspace | Minimum 30-day retention recommended |
| Role | `Microsoft Sentinel Contributor` or higher |
| KQL Knowledge | Basic familiarity helpful (explained throughout) |

> **Estimated Cost:** Azure Sentinel charges ~$2.46/GB ingested. A free trial workspace with minimal log data keeps costs near $0 for this lab.

---

## 🛠️ Tools & Technologies

| Tool | Purpose |
|---|---|
| **Microsoft Sentinel** | Cloud-native SIEM/SOAR platform |
| **KQL (Kusto Query Language)** | Query language for Log Analytics |
| **Azure Log Analytics** | Log storage and query backend |
| **Azure AD / Microsoft Entra ID** | Identity log source (SigninLogs, AuditLogs) |
| **Azure Activity Logs** | Resource-level operation logs |
| **Azure Storage Analytics** | Blob access and storage logs |
| **MITRE ATT&CK Navigator** | Threat technique mapping reference |

---

## 🏗️ Lab Architecture

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                        LOG SOURCES (Data Connectors)                        │
│                                                                             │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐  ┌────────────────┐  │
│  │  Azure AD /  │  │   Azure      │  │   Azure      │  │    Office 365  │  │
│  │  Entra ID    │  │  Activity    │  │   Storage    │  │   / M365 Logs  │  │
│  │  SigninLogs  │  │    Logs      │  │  Analytics   │  │                │  │
│  └──────┬───────┘  └──────┬───────┘  └──────┬───────┘  └───────┬────────┘  │
└─────────┼─────────────────┼─────────────────┼──────────────────┼───────────┘
          │                 │                 │                  │
          └─────────────────┴────────┬────────┴──────────────────┘
                                     │  (Log ingestion via
                                     │   Data Connectors)
                                     ▼
┌──────────────────────────────────────────────────────────────────────────────┐
│                      LOG ANALYTICS WORKSPACE                                 │
│                                                                              │
│   Tables: SigninLogs | AuditLogs | AzureActivity | StorageBlobLogs          │
│           SecurityEvent | OfficeActivity | AADNonInteractiveUserSignInLogs  │
│                                                                              │
│   Retention: 30-730 days   │   Region: East US   │   Tier: Pay-As-You-Go   │
└──────────────────────────────────────┬───────────────────────────────────────┘
                                       │
                                       ▼
┌──────────────────────────────────────────────────────────────────────────────┐
│                         MICROSOFT SENTINEL                                   │
│                                                                              │
│  ┌─────────────────────────────────────────────────────────────────────┐    │
│  │                    ANALYTICS RULES ENGINE                            │    │
│  │                                                                      │    │
│  │  Rule 1: Brute Force Login         Rule 5: After-Hours Access       │    │
│  │  Rule 2: Impossible Travel         Rule 6: New Service Principal    │    │
│  │  Rule 3: Mass File Deletion        Rule 7: Public Blob Access       │    │
│  │  Rule 4: Privileged Role Assign    Rule 8: MFA Fatigue Attack       │    │
│  └──────────────────────────────┬──────────────────────────────────────┘    │
└─────────────────────────────────┼────────────────────────────────────────────┘
                                  │
                    ┌─────────────┴──────────────┐
                    │                            │
                    ▼                            ▼
         ┌──────────────────┐        ┌───────────────────┐
         │     ALERTS       │        │    INCIDENTS       │
         │  (per trigger)   │───────▶│  (grouped alerts) │
         └──────────────────┘        └─────────┬─────────┘
                                               │
                               ┌───────────────┴──────────────┐
                               │                              │
                               ▼                              ▼
                    ┌─────────────────┐           ┌──────────────────┐
                    │  SOC ANALYST    │           │  SOAR PLAYBOOK   │
                    │  INVESTIGATION  │           │  AUTO-RESPONSE   │
                    └─────────────────┘           └──────────────────┘
```

---

## 📐 MITRE ATT&CK Coverage Map

| # | Rule Name | MITRE Tactic | MITRE Technique | Severity |
|---|---|---|---|---|
| 1 | Brute Force Login Detection | Credential Access | T1110 — Brute Force | 🔴 High |
| 2 | Impossible Travel Detection | Initial Access | T1078 — Valid Accounts | 🔴 High |
| 3 | Mass File Deletion | Impact | T1485 — Data Destruction | 🔴 High |
| 4 | Privileged Role Assignment | Privilege Escalation | T1098 — Account Manipulation | 🟠 Medium |
| 5 | After-Hours Access Detection | Initial Access | T1078 — Valid Accounts | 🟡 Low |
| 6 | New Service Principal Created | Persistence | T1136 — Create Account | 🟠 Medium |
| 7 | Azure Storage Public Blob Access | Exfiltration | T1530 — Data from Cloud Storage | 🔴 High |
| 8 | Multiple MFA Failures | Credential Access | T1621 — MFA Request Generation | 🔴 High |

---

## 📚 Step-by-Step Instructions

### Step 1 — Enable Microsoft Sentinel

1. In the **Azure Portal**, search for **"Microsoft Sentinel"**
2. Click **+ Create** → Select or create a **Log Analytics Workspace**
3. Click **Add Microsoft Sentinel**
4. Wait ~2 minutes for provisioning

> 📸 **Screenshot Description:** The Azure Portal showing the Sentinel overview blade with a newly created workspace. The left sidebar displays navigation items: General, Threat Management, Content Management, and Configuration. The workspace shows 0 incidents and 0 alerts in the summary cards at the top.

---

### Step 2 — Connect Data Connectors

Navigate to **Sentinel → Configuration → Data Connectors** and enable:

| Connector | Logs Provided |
|---|---|
| Azure Active Directory | `SigninLogs`, `AuditLogs`, `AADNonInteractiveUserSignInLogs` |
| Azure Activity | `AzureActivity` |
| Microsoft 365 | `OfficeActivity` |
| Azure Storage Account | `StorageBlobLogs` |

**For each connector:**
1. Click the connector tile
2. Click **Open connector page**
3. Follow the **Prerequisites** section
4. Click **Connect**

> 📸 **Screenshot Description:** The Data Connectors gallery showing the Azure Active Directory connector selected. The connector details panel on the right shows "Connected" status with a green checkmark, data received graph showing ingestion over the last 14 days, and the "Instructions" tab with configuration steps completed.

---

### Step 3 — Verify Log Ingestion

Before creating rules, confirm logs are flowing. In **Sentinel → Logs**, run:

```kql
// Check SigninLogs are flowing
SigninLogs
| where TimeGenerated > ago(1h)
| summarize Count = count() by bin(TimeGenerated, 5m)
| render timechart
```

```kql
// Check AuditLogs are flowing
AuditLogs
| where TimeGenerated > ago(1h)
| count
```

> 📸 **Screenshot Description:** The Sentinel Logs query window showing the KQL editor with the timechart query run. The results panel below displays a line chart showing log ingestion volume over the past hour — a steady stream of ~120 events per 5-minute bucket, confirming SigninLogs are flowing correctly.

---

### Step 4 — Create Analytics Rules

Navigate to **Sentinel → Configuration → Analytics → + Create → Scheduled query rule**

For each rule in `detection_rules.kql`:

#### 4a. General Tab
| Field | Value |
|---|---|
| Name | (Rule name from KQL comment header) |
| Description | (Description from KQL comment header) |
| Tactics | (MITRE Tactic from comment header) |
| Severity | (Severity from comment header) |
| Status | Enabled |

#### 4b. Set Rule Logic Tab
- Paste the KQL query body into the **Rule query** box
- Set **Query scheduling** (e.g., run every 5 minutes)
- Set **Lookup data** window (e.g., last 1 hour)
- Configure **Alert threshold** (e.g., > 0 results)

#### 4c. Incident Settings Tab
- Enable **Create incidents from alerts triggered by this rule**
- Configure **Alert grouping** (group related alerts into one incident)

#### 4d. Review + Create
- Review all settings
- Click **Save**

> 📸 **Screenshot Description:** The Analytics Rule wizard showing the "Set Rule Logic" tab. The KQL editor contains the Brute Force Login Detection query. Below the editor, the "Results simulation" panel shows a preview graph of when this rule would have triggered over the past 14 days — showing 3 spikes where the rule would have fired, corresponding to dates with high failed login volumes.

---

### Step 5 — Test Rule Execution

To simulate a brute force attack for testing (in a **lab environment only**):

```powershell
# Simulate multiple failed logins using Azure AD Graph API
# WARNING: Only run this against your OWN test tenant/account

$tenantId = "YOUR_TENANT_ID"
$wrongPassword = "WrongPassword123!"
$testUser = "testuser@yourtenant.onmicrosoft.com"

# Attempt 15 failed logins to trigger the detection threshold
for ($i = 1; $i -le 15; $i++) {
    try {
        $body = @{
            grant_type = "password"
            username   = $testUser
            password   = $wrongPassword
            client_id  = "1950a258-227b-4e31-a9cf-717495945fc2"
            scope      = "openid"
        }
        $result = Invoke-RestMethod -Method POST `
            -Uri "https://login.microsoftonline.com/$tenantId/oauth2/v2.0/token" `
            -Body $body -ErrorAction SilentlyContinue
    } catch {
        Write-Host "Attempt $i failed (expected) — generating SigninLog entry" -ForegroundColor Yellow
    }
    Start-Sleep -Milliseconds 500
}

Write-Host "`n✅ 15 failed login attempts generated. Check Sentinel in ~5 minutes." -ForegroundColor Green
```

> 📸 **Screenshot Description:** PowerShell terminal showing the script executing. Each line prints "Attempt X failed (expected) — generating SigninLog entry" in yellow. After all 15 attempts, the green success message appears. A second window shows the Azure Portal Sentinel Incidents blade with a new "High" severity incident titled "Brute Force Login Detected — 192.168.1.100" that appeared 6 minutes after the script ran.

---

### Step 6 — Investigate a Triggered Incident

1. Navigate to **Sentinel → Threat Management → Incidents**
2. Click on the triggered incident
3. Review the **Incident details** panel:
   - Affected entities (user accounts, IP addresses)
   - Alert timeline
   - Evidence tab
4. Click **Investigate** to open the **Investigation Graph**
5. The graph shows relationships between: `User → IP → Alerts → Timeline`

> 📸 **Screenshot Description:** The Sentinel Investigation Graph for the Brute Force incident. A visual node-link diagram shows a central IP address node (192.168.1.100) connected to 15 alert nodes. The IP node is also linked to a "User" entity node labeled with the target account. On the right panel, IP enrichment data shows the IP geolocated to "Eastern Europe" with a threat intelligence match flagged in red.

---

### Step 7 — Configure Alert Enrichment (Entity Mapping)

In each Analytics Rule, configure **Entity Mapping** to auto-extract IOCs:

| Entity Type | Identifier | KQL Field |
|---|---|---|
| Account | Name | `UserPrincipalName` |
| IP | Address | `IPAddress` |
| Host | HostName | `DeviceName` |
| URL | Url | `ResourceId` |

This enables Sentinel to automatically build entity timelines and enrich incidents with threat intelligence from Microsoft Defender Threat Intelligence (MDTI).

> 📸 **Screenshot Description:** The Analytics Rule editor showing the "Entity mapping" section expanded. Three entity mappings are configured: Account mapped to UserPrincipalName, IP mapped to IPAddress, and Host mapped to DeviceName. Each mapping has a green checkmark indicating valid field names found in the query results schema.

---

## 🔑 Key Concepts Learned

### 1. KQL Fundamentals
```kql
// The core KQL pipeline structure:
TableName                           // Start with a table
| where TimeGenerated > ago(1h)     // Filter time range
| where Condition == "value"         // Apply filters
| summarize Count=count() by Field   // Aggregate data
| where Count > Threshold            // Apply detection threshold
| project Field1, Field2, Field3     // Select output columns
```

### 2. `let` Variables for Tunable Thresholds
KQL `let` statements allow SOC teams to tune detection sensitivity without rewriting the entire rule:
```kql
let threshold = 10;   // Change this one number to adjust sensitivity
let timeWindow = 1h;  // Change the lookback period
```

### 3. Scheduled vs. NRT Rules
| Rule Type | Use Case | Latency |
|---|---|---|
| **Scheduled** | Historical pattern analysis | 5–15 min delay |
| **Near Real-Time (NRT)** | High-priority detections | ~1 min delay |
| **Fusion** | ML-based anomaly correlation | Continuous |

### 4. Alert Deduplication
Sentinel groups repeated alerts into a single **Incident** using the `Alert grouping` setting, preventing alert fatigue in the SOC queue.

### 5. MITRE ATT&CK Integration
Tagging rules with MITRE Tactic/Technique IDs enables the **MITRE ATT&CK coverage view** in Sentinel — showing which parts of the kill chain are monitored vs. blind spots.

---

## 📊 Sample Output

### Sample: Brute Force Alert Triggered
```
Incident ID:     INC-2024-003847
Title:           Brute Force Login Detected
Severity:        High
Status:          New
Time Generated:  2024-11-15T14:32:07Z

Entities:
  - Account:     john.smith@contoso.com
  - IP Address:  185.220.101.47
  - Country:     RU (Russia)

Evidence:
  Failed Login Count:  23
  Time Window:         15 minutes
  Unique Passwords:    23 (password spray pattern)
  Target Account:      john.smith@contoso.com

MITRE ATT&CK:
  Tactic:    Credential Access
  Technique: T1110 — Brute Force
  Sub-tech:  T1110.003 — Password Spraying
```

### Sample: Impossible Travel Alert
```
Incident ID:     INC-2024-003851
Title:           Impossible Travel Detected
Severity:        High
Status:          New

Evidence:
  User:          sarah.jones@contoso.com
  Login 1:       2024-11-15T08:00:01Z — New York, US (40.7128°N, 74.0060°W)
  Login 2:       2024-11-15T08:47:22Z — Moscow, RU (55.7558°N, 37.6173°E)
  Time Delta:    47 minutes
  Distance:      7,518 km
  Required Speed: 9,591 km/h (physically impossible)
```

### Sample: MFA Fatigue Alert
```
Incident ID:     INC-2024-003862
Title:           MFA Fatigue Attack Detected
Severity:        High

Evidence:
  User:            admin@contoso.com
  MFA Failures:    42 in 60 minutes
  Source IPs:      3 unique IPs (rotating)
  Pattern:         Push notification bombardment
  Risk:            User may approve out of frustration
```

### Sentinel Incidents Dashboard Output
```
┌────────────────────────────────────────────────────────────────┐
│  INCIDENTS — Last 24 Hours                          [3 Active] │
├──────┬──────────────────────────────────┬──────────┬───────────┤
│  ID  │  Title                           │ Severity │  Status   │
├──────┼──────────────────────────────────┼──────────┼───────────┤
│ 3847 │ Brute Force Login Detected       │   HIGH   │    New    │
│ 3851 │ Impossible Travel Detected       │   HIGH   │    New    │
│ 3856 │ Privileged Role Assignment Alert │  MEDIUM  │ Active    │
│ 3862 │ MFA Fatigue Attack Detected      │   HIGH   │    New    │
│ 3871 │ Public Blob Access Anomaly       │   HIGH   │ Active    │
└──────┴──────────────────────────────────┴──────────┴───────────┘
```

---

## 🌍 Real-World Application

### How SOC Teams Use These Rules

**1. Tier 1 Analyst Workflow**
When Sentinel generates an incident from these rules, a Tier 1 SOC analyst:
- Reviews the incident entity timeline
- Checks the source IP against threat intelligence feeds
- Looks up the user in HR systems (is this travel expected?)
- Escalates to Tier 2 if confirmed suspicious

**2. Integration with SOAR Playbooks**
These detection rules can trigger automated **Logic App playbooks**:
- `Brute Force` → Auto-block IP in Azure Firewall + notify user's manager
- `Impossible Travel` → Auto-disable account + page on-call analyst
- `MFA Fatigue` → Force MFA re-enrollment + send user security awareness alert
- `Privileged Role Assigned` → Auto-notify Identity team for approval verification

**3. Threat Hunting**
SOC threat hunters use the same KQL logic to perform **proactive hunts** — running queries on 90-day historical data to find threats that evaded detection, rather than waiting for real-time alerts.

**4. Compliance Reporting**
These alerts generate evidence for compliance frameworks:
| Rule | Compliance Relevance |
|---|---|
| Privileged Role Assignment | SOX, ISO 27001 — Access Control |
| After-Hours Access | PCI DSS — Monitoring Requirements |
| Mass File Deletion | GDPR — Data Integrity Controls |
| Public Blob Access | HIPAA — Data at Rest Protection |

**5. Red Team / Purple Team Exercises**
Security teams use these KQL rules as the **detection validation layer** during purple team exercises — red teamers execute the attack techniques, blue teamers verify that the corresponding Sentinel rule fired within the expected timeframe.

---

## 📁 Lab Files

| File | Description |
|---|---|
| `README.md` | This lab write-up |
| `detection_rules.kql` | All 8 production KQL detection rules |

---

## 🔗 References

| Resource | URL |
|---|---|
| Microsoft Sentinel Documentation | https://learn.microsoft.com/en-us/azure/sentinel/ |
| KQL Quick Reference | https://learn.microsoft.com/en-us/azure/data-explorer/kql-quick-reference |
| MITRE ATT&CK Cloud Matrix | https://attack.mitre.org/matrices/enterprise/cloud/ |
| Sentinel Analytics Rule Creation | https://learn.microsoft.com/en-us/azure/sentinel/detect-threats-custom |
| KQL for Sentinel — MS Learn Path | https://learn.microsoft.com/en-us/training/paths/sc-200-utilize-kql-for-azure-sentinel/ |
| Sentinel GitHub Community Rules | https://github.com/Azure/Azure-Sentinel/tree/master/Detections |
| MITRE ATT&CK Navigator | https://mitre-attack.github.io/attack-navigator/ |

---

## ✅ Lab Completion Checklist

- [ ] Microsoft Sentinel workspace provisioned
- [ ] All 4 data connectors enabled and showing data
- [ ] Log ingestion verified via KQL queries
- [ ] All 8 analytics rules created and enabled
- [ ] Rule test executed (simulated brute force)
- [ ] At least one incident investigated in the Investigation Graph
- [ ] Entity mapping configured on each rule
- [ ] MITRE ATT&CK coverage view reviewed in Sentinel

---

*Lab 02 of the CyberZag Azure Security Portfolio | Last Updated: August 2026*

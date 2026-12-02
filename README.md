# ☁️ Azure Security Labs — CyberZag Portfolio

![Azure](https://img.shields.io/badge/Microsoft%20Azure-0089D6?style=for-the-badge&logo=microsoftazure&logoColor=white)
![Python](https://img.shields.io/badge/Python-3776AB?style=for-the-badge&logo=python&logoColor=white)
![KQL](https://img.shields.io/badge/KQL-Sentinel-purple?style=for-the-badge&logo=microsoftazure&logoColor=white)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-Mapped-red?style=for-the-badge)

---

## 🎯 Objective

Lab exercises in Python and KQL on Azure and Microsoft Entra ID security topics. The tools run in a mock mode on fictional data (contoso.com). They have not been run against a production tenant. This is lab work, not professional SOC or cloud-security experience.

---

## 📋 Lab Index

| # | Lab Title | Difficulty | Tools Used | MITRE Techniques | Status |
|---|-----------|------------|------------|------------------|--------|
| 01 | [Entra ID Security Auditor](./01-entra-id-audit/) | 🟡 Intermediate | Python, Microsoft Graph API | T1078 · T1136 | Written, mock mode only |
| 02 | [Sentinel Detection Rules](./02-sentinel-detection-rules/) | 🟡 Intermediate | KQL, Microsoft Sentinel | T1110 · T1539 | Written, mock mode only |
| 03 | [Activity Log Analyzer](./03-activity-log-analyzer/) | 🟡 Intermediate | Python, Azure SDK | T1562 · T1485 | Written, mock mode only |

### MITRE ATT&CK Technique Reference

| Technique ID | Name | Covered In |
|-------------|------|------------|
| T1078 | Valid Accounts | Lab 01 |
| T1136 | Create Account | Lab 01 |
| T1110 | Brute Force | Lab 02 |
| T1539 | Steal Web Session Cookie | Lab 02 |
| T1562 | Impair Defenses | Lab 03 |
| T1485 | Data Destruction | Lab 03 |

---

## ✅ Prerequisites

- **Azure Free Account** — [portal.azure.com](https://portal.azure.com)
- Python 3.8+, Azure CLI, Git, VS Code
- Owner/Contributor role on Azure subscription

---

What each lab practises: Lab 01 reviewing privileged access, Lab 02 writing and tuning KQL detections, Lab 03 reading an activity log for suspicious changes.

---

<div align="center">

**CyberZag Portfolio** · Azure Security Labs · 2026

</div>
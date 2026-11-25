# Part 1 — SOC Incident Investigation & Detection Report

**Analyst:** Angelo J. Ramirez  
**Organization:** SilverMesa Hospitality Group (Simulated Case Study)  
**Incident ID:** INC-2026-1117-BEC  
**Incident Classification:** Business Email Compromise (BEC) — Cloud Identity Takeover & Financial Fraud Attempt  
**Date Analyzed:** November 2026  

---

## 1. Executive Summary
On November 17, 2026, an external threat actor compromised the Microsoft 365 account of SilverMesa Hospitality Group’s Finance Manager (`m.chen@silvermesagroup.com`) via an Adversary-in-the-Middle (AitM) session token hijack originating from a Frankfurt, Germany VPS (`91.214.124.88`). Within 14 minutes of initial access, the attacker established **two independent persistence mechanisms**—registering a rogue Microsoft Authenticator device (`Pixel-Emulator-09`) and granting delegated OAuth permissions (`Mail.ReadWrite`, `MailboxSettings.ReadWrite`, `offline_access`) to an unverified application (`Office365 Document Sync`). The attacker then created a hidden Outlook inbox rule (`"."`) to conceal vendor replies, searched Finance invoice threads, sent a fraudulent wire-redirection email targeting an **\$84,500** vendor payment (`Apex Linen Supply — Q4 Invoice #44812`), and hard-deleted the sent message to evade detection.

---

## 2. Triage Summary — Separating Real Compromise from Noise
Triaging 94 Microsoft Entra sign-in events via command-line JSON filtering (`jq`) separated three distinct clusters of flagged activity:

| Activity Cluster | Source IP / Location | Disposition | Analyst Reasoning |
|---|---|---|---|
| `d.ortega@silvermesagroup.com` (1 login) | `104.12.88.203` (Dallas, TX) | **Benign / Red Herring** | Single successful login on a **corporate-managed device** (`SM-SLS-LT01`, `isManagedDevice=true`, familiar Chrome browser) consistent with legitimate executive travel. |
| 4 accounts (`j.brooks`, `k.morales`, `a.foster`, `c.rivera`) | `185.220.101.44` (Amsterdam, NL) | **Unsuccessful Password Spray (Noise)** | Multiple accounts targeted sequentially with `Python-Requests` from a Tor exit/research IP; **100% failed** (`errorCode: 50126`), unrelated IP/tooling to the Frankfurt compromise. Documented for monitoring. |
| `m.chen@silvermesagroup.com` (3 sign-ins + directory & mailbox actions) | `91.214.124.88` (Frankfurt, DE) | **Confirmed Compromise (True Positive)** | High-risk sign-in from an **unmanaged Linux host** (`Firefox 131.0`) on a commercial VPS (`AS206092`) 12 minutes after a legitimate Las Vegas login, bypassing MFA via imported session claim (AitM), followed immediately by dual persistence and wire fraud. |

---

## 3. Reconstructed Attack Timeline

| Timestamp (UTC) | Timestamp (PST) | Log Source | Event Summary | MITRE ATT&CK |
|---|---|---|---|---|
| `17:11:04Z` | `09:11:04 AM` | Entra Sign-In | Baseline legitimate login by `m.chen` from Las Vegas, NV (`72.193.44.18`, managed `SM-FIN-LT04`, Edge). | *(Baseline)* |
| `17:23:41Z` | `09:23:41 AM` | Entra Sign-In | **Initial Access:** Unmanaged Linux/Firefox login from Frankfurt VPS (`91.214.124.88`) to `Office 365 Shell WCSS-Client`; `MFA satisfied by imported session claim (AitM suspected)`. | `T1539` / `T1550.004` (Web Session Cookie) |
| `17:24:55Z` | `09:24:55 AM` | Entra Sign-In | Attacker accesses `My Signins / Security Info` portal from `91.214.124.88`. | `T1078.004` (Cloud Accounts) |
| `17:25:19Z` | `09:25:19 AM` | Entra Audit | **Persistence #1:** Registered rogue MFA device (`Microsoft Authenticator App — Pixel-Emulator-09`) while keeping victim's original MFA intact to avoid alerting the user. | `T1098.005` (Device Registration) |
| `17:26:52Z` | `09:26:52 AM` | Entra Audit | **Persistence #2:** Consented to unverified OAuth app `Office365 Document Sync` (`9f4e2c11-7b31-4a90-81c2-5e8d1a004f22`) with `Mail.ReadWrite`, `MailboxSettings.ReadWrite`, and `offline_access`. | `T1528` / `T1098.003` (Illicit OAuth Consent) |
| `17:27:14Z` | `09:27:14 AM` | Entra Sign-In | Attacker signs into `Outlook Online` authenticating with the newly registered rogue authenticator. | `T1078.004` |
| `17:28:10Z` | `09:28:10 AM` | Exchange Audit | **Defense Evasion:** Created hidden inbox rule named `"."` moving messages containing `invoice`, `wire`, `ACH`, `payment`, or `bank` to `RSS Feeds`, marking as read (`StopProcessingRules=True`). | `T1564.008` (Email Hiding Rules) |
| `17:31:05Z` | `09:31:05 AM` | Exchange Audit | **Collection:** Accessed 14 mailbox items matching `invoice OR wire`, including `Apex Linen Supply - Q4 Invoice #44812 - $84,500`. | `T1114.002` (Remote Email Collection) |
| `17:36:22Z` | `09:36:22 AM` | Exchange Audit | **Financial Fraud Attempt:** Sent email to `ar@apexlinensupply.example` (`RE: Q4 Invoice #44812 - Urgent Updated ACH/Wire Routing Instructions`) attempting to divert **\$84,500**. | `T1657` (Financial Theft) |
| `17:37:04Z` | `09:37:04 AM` | Exchange Audit | **Anti-Forensics:** Executed `HardDelete` on the fraudulent message in `Sent Items` to conceal the attack from `m.chen`. | `T1070` (Indicator Removal) |

---

## 4. Indicators of Compromise (IOCs)
* **Attacker IP / Infrastructure:** `91.214.124.88` — `CloudHost VPS GmbH (AS206092)`, Frankfurt, DE
* **Attacker User-Agent:** `Mozilla/5.0 (X11; Linux x86_64; rv:131.0) Firefox/131.0`
* **Rogue MFA Device:** `Microsoft Authenticator App (Device: Pixel-Emulator-09)`
* **Malicious OAuth Application:** `Office365 Document Sync` — App ID `9f4e2c11-7b31-4a90-81c2-5e8d1a004f22` (Unverified Publisher)
* **Malicious Inbox Rule:** Name `"."` | Keywords: `invoice, wire, ACH, payment, bank` | Destination: `RSS Feeds` (`MarkAsRead=True`)
* **Background Spray IP (Separate / Unsuccessful):** `185.220.101.44` (Amsterdam, NL)

---

## 5. Cloud-Native Containment & Eradication Playbook
Because this is a cloud identity compromise (not an on-prem workstation malware infection), containment focuses on **identity, tokens, OAuth grants, mailbox artifacts, and immediate financial fraud prevention**:

1. **Immediate Financial Halt (Out-of-Band):** Contact `m.chen`, SilverMesa's Accounts Payable/CFO, and **Apex Linen Supply** via verified phone numbers (never via the compromised mailbox) to halt any wire/ACH change on **Invoice #44812 (\$84,500)**.
2. **Revoke Active Sessions & Block Sign-In:** Immediately disable/block sign-in for `m.chen@silvermesagroup.com` in Entra ID and execute **Revoke Sessions** (`Revoke-MgUserSignInSession`) to invalidate stolen AitM refresh tokens.
3. **Eradicate Persistence #1 (MFA):** Remove the unauthorized `Pixel-Emulator-09` Microsoft Authenticator registration from `m.chen`'s authentication methods.
4. **Eradicate Persistence #2 (OAuth App):** Revoke delegated permissions and remove the Enterprise App grant for `Office365 Document Sync` (`9f4e2c11-7b31-4a90-81c2-5e8d1a004f22`). *(Critical step: because `offline_access` was granted, a password reset alone would NOT terminate the app's refresh token.)*
5. **Clean Mailbox & Preserve Evidence:** Export Exchange audit logs and Recoverable Items (Purges) for forensic preservation, then delete the hidden `"."` inbox rule and audit `m.chen`'s mailbox for any additional forwarding rules or sent emails to other vendors.
6. **Controlled Account Recovery:** Reset `m.chen`'s password via IT-verified out-of-band identity check, re-enroll phishing-resistant MFA (FIDO2/Passkey or Authenticator with number matching), and monitor sign-in/mailbox activity closely for 14 days.

---

## 6. Detection Engineering
To prevent a repeat attack from going unnoticed until money moves, two detection artifacts were authored in `detections/`:
* **Microsoft Sentinel KQL Queries:** [`detections/m365_bec_hunting.kql`](../detections/m365_bec_hunting.kql) — correlates unmanaged/high-risk sign-ins with MFA registration, illicit OAuth consent (`Mail.ReadWrite` + `offline_access`), and hidden wire/invoice inbox rules.
* **Sigma Detection Rule:** [`detections/m365_bec_rules.yml`](../detections/m365_bec_rules.yml) — vendor-neutral SIEM rule for suspicious BEC inbox-hiding rules (`RSS Feeds` / `MarkAsRead` + financial keywords).

---

## 7. Investigation Commands Used (`jq` CLI Triage)
```bash
# 1. Surface non-baseline risk sign-ins across 94 Entra events
jq -r 'select(.riskLevel != "none") | "\(.timestamp_utc) | \(.userPrincipalName) | \(.status) | \(.riskLevel) | \(.location) | \(.ipAddress) | managed=\(.isManagedDevice) | \(.browser)"' data/entra_signin_logs.jsonl

# 2. Pivot on m.chen full sign-in timeline (identifying AitM imported session claim)
jq 'select(.userPrincipalName == "m.chen@silvermesagroup.com") | {time: .timestamp_utc, app: .appDisplayName, ip: .ipAddress, loc: .location, managed: .isManagedDevice, mfa: .mfaResult}' data/entra_signin_logs.jsonl

# 3. Inspect Entra directory audit logs for persistence (rogue MFA + OAuth app consent)
jq 'select(.initiatedBy == "m.chen@silvermesagroup.com" or .targetResource == "m.chen@silvermesagroup.com")' data/entra_audit_logs.jsonl

# 4. Inspect Exchange audit logs for defense evasion, invoice access, and BEC wire fraud
jq 'select(.userId == "m.chen@silvermesagroup.com")' data/exchange_audit_logs.jsonl
```

# Part 1: SOC Incident Investigation & Detection Report

**Analyst:** Angelo J. Ramirez  
**Organization:** SilverMesa Hospitality Group (Simulated Case Study)  
**Incident ID:** INC-2026-1117-BEC  
**Classification:** Business Email Compromise (BEC) / Cloud Identity Takeover  
**Date Analyzed:** November 2026  

---

## 1. Executive Summary
On November 17, 2026, an external attacker gained unauthorized access to the Microsoft 365 account of SilverMesa Hospitality Group's Finance Manager (`m.chen@silvermesagroup.com`). The login came from a Frankfurt, Germany VPS (`91.214.124.88`) and bypassed MFA through an Adversary-in-the-Middle (AitM) imported session claim.

Within 14 minutes, the attacker set up two separate persistence methods: registering a new Microsoft Authenticator device (`Pixel-Emulator-09`) while leaving the legitimate user's MFA intact, and granting delegated OAuth permissions (`Mail.ReadWrite`, `MailboxSettings.ReadWrite`, and `offline_access`) to an unverified application named `Office365 Document Sync`. From there, the attacker created a hidden `"."` Outlook inbox rule to hide vendor replies, searched Finance invoice threads, sent a spoofed payment-change email targeting an $84,500 vendor invoice (`Apex Linen Supply - Q4 Invoice #44812`), and hard-deleted the sent email to cover their tracks.

---

## 2. Triage Summary (Separating Signal from Noise)
Filtering the 94 Entra ID sign-in events from the command line with `jq` narrowed the queue down to three flagged clusters:

| Activity Cluster | Source IP / Location | Disposition | Reasoning |
|---|---|---|---|
| `d.ortega@silvermesagroup.com` (1 login) | `104.12.88.203` (Dallas, TX) | Benign (Red Herring) | Single login from a corporate-managed device (`SM-SLS-LT01`, `isManagedDevice=true`, familiar Chrome browser), consistent with normal business travel. |
| 4 accounts (`j.brooks`, `k.morales`, `a.foster`, `c.rivera`) | `185.220.101.44` (Amsterdam, NL) | Failed Password Spray (Noise) | Sequential failed logins (`errorCode: 50126`) across multiple accounts using `Python-Requests` from a Tor exit/research IP. All attempts failed and used different infrastructure from the Frankfurt compromise. |
| `m.chen@silvermesagroup.com` (3 sign-ins + audit/mailbox activity) | `91.214.124.88` (Frankfurt, DE) | Confirmed Compromise | High-risk login from an unmanaged Linux host (`Firefox 131.0`) on a VPS (`AS206092`) 12 minutes after a legitimate Las Vegas sign-in, followed immediately by persistence and wire fraud activity. |

---

## 3. Attack Timeline

| Timestamp (UTC) | Timestamp (PST) | Log Source | Event Summary | MITRE ATT&CK |
|---|---|---|---|---|
| `17:11:04Z` | `09:11:04 AM` | Entra Sign-In | Legitimate sign-in by `m.chen` from Las Vegas, NV (`72.193.44.18`, managed `SM-FIN-LT04`, Edge). | Baseline |
| `17:23:41Z` | `09:23:41 AM` | Entra Sign-In | Unmanaged Linux/Firefox sign-in from Frankfurt VPS (`91.214.124.88`) to `Office 365 Shell WCSS-Client`; `MFA satisfied by imported session claim (AitM suspected)`. | `T1539` / `T1550.004` |
| `17:24:55Z` | `09:24:55 AM` | Entra Sign-In | Attacker accesses `My Signins / Security Info` portal from `91.214.124.88`. | `T1078.004` |
| `17:25:19Z` | `09:25:19 AM` | Entra Audit | Persistence #1: Registered new MFA method (`Microsoft Authenticator App - Pixel-Emulator-09`) so the attacker could authenticate without locking out `m.chen`. | `T1098.005` |
| `17:26:52Z` | `09:26:52 AM` | Entra Audit | Persistence #2: Consented to unverified OAuth app `Office365 Document Sync` (`9f4e2c11-7b31-4a90-81c2-5e8d1a004f22`) with `Mail.ReadWrite`, `MailboxSettings.ReadWrite`, and `offline_access`. | `T1528` / `T1098.003` |
| `17:27:14Z` | `09:27:14 AM` | Entra Sign-In | Attacker signs into `Outlook Online` using the newly added authenticator app. | `T1078.004` |
| `17:28:10Z` | `09:28:10 AM` | Exchange Audit | Defense Evasion: Created hidden inbox rule named `"."` routing emails matching `invoice`, `wire`, `ACH`, `payment`, or `bank` to `RSS Feeds` with `MarkAsRead=True` and `StopProcessingRules=True`. | `T1564.008` |
| `17:31:05Z` | `09:31:05 AM` | Exchange Audit | Collection: Accessed 14 items matching `invoice OR wire`, including `Apex Linen Supply - Q4 Invoice #44812` ($84,500). | `T1114.002` |
| `17:36:22Z` | `09:36:22 AM` | Exchange Audit | Financial Fraud Attempt: Sent email to `ar@apexlinensupply.example` (`RE: Q4 Invoice #44812 - Urgent Updated ACH/Wire Routing Instructions`) to divert the $84,500 payment. | `T1657` |
| `17:37:04Z` | `09:37:04 AM` | Exchange Audit | Indicator Removal: Ran `HardDelete` on the fraudulent email in `Sent Items`. | `T1070` |

---

## 4. Indicators of Compromise (IOCs)
* **Attacker IP / ASN:** `91.214.124.88` (`CloudHost VPS GmbH / AS206092`, Frankfurt, DE)
* **User-Agent:** `Mozilla/5.0 (X11; Linux x86_64; rv:131.0) Firefox/131.0`
* **Rogue MFA Device:** `Microsoft Authenticator App (Device: Pixel-Emulator-09)`
* **Malicious OAuth App:** `Office365 Document Sync` (`9f4e2c11-7b31-4a90-81c2-5e8d1a004f22`, Unverified Publisher)
* **Hidden Inbox Rule:** Name `"."` | Keywords: `invoice, wire, ACH, payment, bank` | Folder: `RSS Feeds` (`MarkAsRead=True`)
* **Separate Spray IP (Failed):** `185.220.101.44` (Amsterdam, NL)

---

## 5. Containment & Eradication Plan (Cloud Identity)
Because this attack took place entirely in Microsoft 365 rather than on a local workstation, containment focuses on identity sessions, persistence removal, and stopping the wire transfer:

1. **Out-of-Band Financial Alert:** Call `m.chen`, Accounts Payable/Finance leadership, and Apex Linen Supply directly by phone (never through the compromised email account) to stop any ACH/wire changes on Invoice #44812 ($84,500).
2. **Block Sign-In & Revoke Active Sessions:** Disable `m.chen@silvermesagroup.com` in Entra ID and revoke all refresh tokens/sessions (`Revoke-MgUserSignInSession`) to kill the stolen AitM session.
3. **Remove Rogue MFA Device:** Delete `Pixel-Emulator-09` from `m.chen`'s registered authentication methods.
4. **Revoke OAuth App Consent:** Delete the delegated consent grant for `Office365 Document Sync` (`9f4e2c11-7b31-4a90-81c2-5e8d1a004f22`). Because `offline_access` was granted, resetting the password alone would leave the app with valid API refresh tokens.
5. **Clean Mailbox & Preserve Evidence:** Preserve Exchange audit logs and Recoverable Items, delete the `"."` inbox rule, and verify no other forwarding rules or fraudulent emails were sent to other vendors.
6. **Account Recovery:** Reset `m.chen`'s password after verifying identity out-of-band, re-enroll phishing-resistant MFA (passkey/FIDO2 or Authenticator with number matching), and monitor the account for 14 days.

---

## 6. Detection Logic
To catch this pattern earlier next time, the indicators above were mapped into two detection files in `detections/`:
* **Microsoft Sentinel KQL (`detections/m365_bec_hunting.kql`):** Correlates medium/high-risk or unmanaged sign-ins with MFA registrations or OAuth consent grants within 30 minutes, and flags Exchange inbox rules combining financial keywords with hiding actions.
* **Sigma Rule (`detections/m365_bec_rules.yml`):** Vendor-neutral YAML rule detecting BEC financial hiding rules (`RSS Feeds`, `Deleted Items`, `MarkAsRead=True`).

---

## 7. CLI Triage Commands (`jq`)
```bash
# 1. Filter out normal "none" risk sign-ins across 94 Entra events
jq -r 'select(.riskLevel != "none") | "\(.timestamp_utc) | \(.userPrincipalName) | \(.status) | \(.riskLevel) | \(.location) | \(.ipAddress) | managed=\(.isManagedDevice) | \(.browser)"' data/entra_signin_logs.jsonl

# 2. Check m.chen sign-in timeline and MFA claims
jq 'select(.userPrincipalName == "m.chen@silvermesagroup.com") | {time: .timestamp_utc, app: .appDisplayName, ip: .ipAddress, loc: .location, managed: .isManagedDevice, mfa: .mfaResult}' data/entra_signin_logs.jsonl

# 3. Check Entra directory audit logs for persistence
jq 'select(.initiatedBy == "m.chen@silvermesagroup.com" or .targetResource == "m.chen@silvermesagroup.com")' data/entra_audit_logs.jsonl

# 4. Check Exchange audit logs for inbox rules, reads, and sent messages
jq 'select(.userId == "m.chen@silvermesagroup.com")' data/exchange_audit_logs.jsonl
```

# Part 2 — Post-Incident GRC Package (NIST CSF 2.0, Risk Register & AI Vendor Review)

**Analyst:** Angelo J. Ramirez  
**Organization:** SilverMesa Hospitality Group (Simulated Case Study)  
**Frameworks & Standards Referenced:** NIST CSF 2.0, NIST SP 800-30 Rev. 1, NIST AI RMF (Governance Context), PCI-DSS / Privacy Alignment  
**Date:** November 2026  

---

## 1. NIST CSF 2.0 Control Gap Assessment (Post-BEC)

Following the November 17, 2026 compromise of `m.chen@silvermesagroup.com` (see [Part 1 SOC Investigation Report](part1_soc_investigation_report.md)), existing policies (`POL-AC-01` and `POL-TPRM-02`) were audited against **NIST CSF 2.0** outcomes. While SilverMesa was "technically compliant" with its legacy wording (*"All employees shall have MFA enabled"*), four critical control design gaps enabled the attack and exposed the organization to unvetted SaaS/AI risk:

| Control Area | NIST CSF 2.0 Subcategory | Current State (Observed Gap) | Recommended Target State | Priority |
|---|---|---|---|---|
| **Phishing-Resistant Authentication** | `PR.AA-03` | Basic MFA enabled without phishing-resistant methods or number matching; vulnerable to AitM session token hijacking. | Enforce **FIDO2/Passkeys** (phishing-resistant MFA) for Finance, Executives, and IT Admins; enforce number matching + external email warning banners + quarterly phishing awareness training company-wide. | **Critical** |
| **MFA Device Registration & Conditional Access** | `PR.AA-01` / `PR.AA-05` | Any active session from an unmanaged device or foreign VPS IP can register a new MFA device (`Pixel-Emulator-09`). | Restrict **MFA security-info registration** via Conditional Access to **corporate-managed devices and trusted corporate IPs** (or IT-issued Temporary Access Passes). Block unmanaged/high-risk foreign VPS sign-ins. | **Critical** |
| **Third-Party OAuth App Consent** | `PR.AA-05` | Standard employees can self-consent to unverified third-party OAuth apps requesting `Mail.ReadWrite` and `offline_access`. | **Disable user OAuth consent** globally; implement an **Admin Consent Workflow** requiring IT/Security review before any app receives mailbox or Graph API permissions. | **Critical** |
| **SaaS & AI Vendor Risk Governance** | `GV.SC-04` / `GV.OC-03` | `POL-TPRM-02` only triggers IT review for software costing **> \$25,000/yr**, creating a massive blind spot for free/low-cost SaaS and AI tools requesting sensitive data access. | Revise `POL-TPRM-02` so security review triggers on **data sensitivity & permission scope** (any tool accessing M365, Finance, PII, or PCI-adjacent data—regardless of cost), requiring a security questionnaire, independent assurance (SOC 2 / pen test), AI model-training opt-out, and formal Risk Acceptance for exceptions. | **High** |
| **Cloud Identity & Mailbox Detection** | `DE.CM-03` / `DE.AE-02` | Attack went undetected until manual triage despite high-risk sign-in, rogue MFA enrollment, OAuth consent, and hidden `"."` inbox rule. | Deploy automated SIEM alerts (KQL/Sigma in `detections/`) correlating risky/unmanaged sign-ins with persistence events and financial inbox-hiding rules. | **High** |

---

## 2. Corporate Risk Register (Top Post-Incident Risks)

Evaluated using **NIST SP 800-30 Rev. 1** qualitative risk methodology:

| Risk ID | Risk Title & Description | Threat Source / Vulnerability | Likelihood | Impact | Inherent Risk | Recommended Treatment | Risk Owner |
|---|---|---|---|---|---|---|---|
| **RSK-001** | **AitM Session Hijack & Rogue MFA Registration:** Attackers bypass legacy MFA via session theft and silently add persistent MFA devices from unmanaged/foreign IPs. | External BEC actor exploiting lack of phishing-resistant MFA and unrestricted MFA registration (`POL-AC-01` gap). | High | High | **Critical** | **Mitigate:** Enforce FIDO2/Passkeys for Finance/Exec/IT; restrict MFA registration to managed devices/trusted IPs via Conditional Access. | IT Manager / CISO |
| **RSK-002** | **Illicit OAuth Consent Persistence:** Compromised or tricked users grant unverified apps `Mail.ReadWrite` + `offline_access`, maintaining mailbox access even after password resets. | External attacker exploiting default-enabled user OAuth consent in Entra ID. | High | High | **Critical** | **Mitigate:** Disable user app consent tenant-wide; require IT/Security Admin Consent review and quarterly Enterprise App audits. | IT Manager |
| **RSK-003** | **Unvetted Third-Party AI Inbox Access (`MailSpark AI`):** Granting a 7-month-old startup without SOC 2 or pen test persistent `Mail.ReadWrite` + `offline_access` across Sales and Finance introduces severe supply-chain breach and AI data-leakage risk. | Supply-chain compromise of startup vendor OR sensitive financial/customer data ingested into third-party AI training pipelines (`POL-TPRM-02` \$25k threshold gap). | High | High | **Critical** | **Avoid / Mitigate / Transfer:** Block Monday rollout; require SOC 2 or independent pen test, least-privilege scoping, written AI zero-training addendum, and cyber liability/indemnification minimums—or require signed Executive Risk Acceptance. | VP of Sales & CFO (Business Risk Owners) |

---

## 3. Executive Risk Memo — MailSpark AI Vendor Request

**To:** David Ortega (VP of Sales), Finance Leadership (CFO), Raj Patel (IT Manager)  
**From:** Security & GRC Team  
**Date:** December 4, 2026  
**Subject:** Security & Risk Review — MailSpark AI Rollout Request (Action / Decision Required)

### Executive Summary
Security & GRC **cannot approve** the requested Monday rollout of **MailSpark AI** across Sales and Finance under its current terms and permission scope. While the \$9,600 annual price falls below our legacy \$25,000 procurement review threshold, the technical and financial risk exposure far exceeds the software's cost—particularly two weeks after an active **\$84,500** Finance Business Email Compromise (BEC) attempt.

### Key Risk Findings
1. **Supply-Chain Persistence Risk (`Mail.ReadWrite` + `offline_access`):**
   Granting tenant-wide `Mail.ReadWrite` and `offline_access` replicates the exact persistence mechanism exploited in our November 17 BEC incident—except across **every Sales and Finance mailbox simultaneously**. If MailSpark AI suffers a breach, threat actors inherit persistent read/write access to vendor invoices, wire threads, and customer communications across both departments.
2. **Zero Independent Security Assurance:**
   MailSpark AI is a 7-month-old startup with **neither a SOC 2 Type I/II report nor an independent penetration test** (with SOC 2 pushed to Q3 2027). Without baseline assurance or a completed security questionnaire, SilverMesa has no verified evidence of their encryption, access controls, or incident response readiness—and a seed-stage startup likely lacks the financial capacity/cyber insurance to reimburse SilverMesa for a major breach even under an indemnification clause.
3. **AI Data Training & Confidentiality Exposure:**
   Their default Terms of Service permit using customer interaction data to train/improve their AI models. Exposing Finance invoices, vendor banking details, and sensitive guest/customer data to third-party model training creates confidentiality, contractual, and regulatory/privacy exposure (e.g., privacy statutes and financial/PCI-adjacent data-handling obligations).

### Recommended Path Forward (Executive Options)

To support Q4 Sales velocity without exposing Finance to an unmitigated breach, we recommend choosing one of the following options:

* **Option A — Evaluate Compliant Alternatives or Scoped Sales-Only Pilot (Recommended):**
  * **Exclude Finance mailboxes completely** from any early-stage AI email tool.
  * Either select an established, SOC 2 Type II–certified alternative (e.g., Microsoft 365 Copilot within our existing Entra/compliance boundary), **or** hold MailSpark AI until they complete: (1) a lightweight security questionnaire + independent pen test, (2) a **written Data Processing Addendum (DPA) with explicit AI model-training opt-out**, (3) contractual breach notification & cyber-liability insurance minimums, and (4) a limited **3–5 user Sales-only pilot** using least-privilege permissions.
* **Option B — Defer Until Full Vendor Assurance:**
  * Pause onboarding until MailSpark AI delivers a clean SOC 2 Type I/II report and independent penetration test.
* **Option C — Formal Executive Risk Acceptance (Not Recommended):**
  * Because Security advises on risk while business leadership owns business risk, proceeding on Monday without mitigations requires logging **RSK-003 (Critical)** in the Corporate Risk Register with **formal written Risk Acceptance sign-off from both the VP of Sales and the CFO** (as Finance Data Owner), acknowledging full accountability for potential financial, operational, or privacy impacts.

### Policy Follow-Up
Regardless of the MailSpark AI decision, GRC recommends an immediate update to `POL-TPRM-02` so that **any** SaaS or AI tool requesting Microsoft 365 API access or handling Finance/PII data triggers a mandatory security review regardless of dollar cost.

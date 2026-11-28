# Part 2: Post-Incident GRC Package (NIST CSF 2.0, Risk Register & AI Vendor Review)

**Analyst:** Angelo J. Ramirez  
**Organization:** SilverMesa Hospitality Group (Simulated Case Study)  
**Frameworks Referenced:** NIST CSF 2.0, NIST SP 800-30 Rev. 1, NIST AI RMF, PCI-DSS / Privacy Alignment  
**Date:** November 2026  

---

## 1. NIST CSF 2.0 Control Gap Assessment

After investigating the November 17 BEC incident (see [Part 1 SOC Investigation Report](part1_soc_investigation_report.md)), SilverMesa's legacy policies (`POL-AC-01` and `POL-TPRM-02`) were reviewed against NIST CSF 2.0. Although IT was technically compliant with the existing wording ("All employees shall have MFA enabled"), the review surfaced five practical control gaps:

| Control Area | NIST CSF 2.0 | Observed Gap | Recommended Target State | Priority |
|---|---|---|---|---|
| Phishing-Resistant MFA | `PR.AA-03` | Basic MFA lacked phishing resistance and number matching, leaving Finance exposed to AitM session theft. | Enforce FIDO2/Passkeys for Finance, Executives, and IT Admins. Enable number matching, external email warning banners, and quarterly phishing training company-wide. | Critical |
| MFA Registration & Device Controls | `PR.AA-01` / `PR.AA-05` | Any active session from an unmanaged device or foreign VPS IP could register a new MFA device (`Pixel-Emulator-09`). | Restrict MFA security-info registration to corporate-managed devices and trusted corporate IPs (or IT-issued Temporary Access Passes). Block high-risk foreign VPS sign-ins via Conditional Access. | Critical |
| Third-Party OAuth App Consent | `PR.AA-05` | Standard users could self-consent to unverified apps requesting `Mail.ReadWrite` and `offline_access`. | Disable user OAuth consent tenant-wide and require IT/Security Admin Consent approval before any app receives Graph API or mailbox permissions. | Critical |
| SaaS & AI Vendor Governance | `GV.SC-04` / `GV.OC-03` | `POL-TPRM-02` only triggers IT review for software costing over $25,000/yr, missing free or lower-cost SaaS/AI tools that request sensitive mailbox access. | Update `POL-TPRM-02` so security review triggers on data sensitivity and API permission scope rather than price alone. Require a security questionnaire, independent assurance (SOC 2 or pen test), AI zero-training clauses, and formal Risk Acceptance for exceptions. | High |
| Cloud Identity & Mailbox Alerting | `DE.CM-03` / `DE.AE-02` | High-risk sign-ins, rogue MFA enrollment, OAuth consent, and the hidden `"."` inbox rule did not trigger automated alerts. | Deploy SIEM detection rules (`detections/`) monitoring risky sign-in persistence chains and financial inbox-hiding rules. | High |

---

## 2. Corporate Risk Register (NIST SP 800-30 Qualitative Scoring)

| Risk ID | Risk Description | Threat / Vulnerability | Likelihood | Impact | Inherent Risk | Recommended Treatment | Risk Owner |
|---|---|---|---|---|---|---|---|
| RSK-001 | AitM session hijack and unauthorized MFA registration from unmanaged/foreign IPs. | External BEC actor exploiting legacy MFA and unrestricted MFA registration (`POL-AC-01` gap). | High | High | Critical | Mitigate: Enforce phishing-resistant MFA for high-risk roles and restrict MFA registration to managed devices/trusted IPs. | IT Manager / CISO |
| RSK-002 | Persistent mailbox access via illicit user OAuth consent (`Mail.ReadWrite` + `offline_access`) that survives password resets. | External attacker exploiting default-enabled user OAuth consent in Entra ID. | High | High | Critical | Mitigate: Disable user OAuth consent globally, enforce Admin Consent Workflow, and run quarterly Enterprise App audits. | IT Manager |
| RSK-003 | Unvetted third-party AI tool (`MailSpark AI`) requesting tenant-wide Sales and Finance mailbox read/write access without SOC 2, pen test, or AI training opt-out. | Supply-chain compromise of a seed-stage vendor or sensitive financial/customer data used in AI model training (`POL-TPRM-02` cost threshold gap). | High | High | Critical | Avoid / Mitigate / Transfer: Hold rollout until independent assurance (SOC 2 or pen test), written AI training opt-out, least-privilege scoping, and cyber-liability minimums are in place, or require signed Executive Risk Acceptance. | VP of Sales & CFO |

---

## 3. Executive Risk Memo: MailSpark AI Vendor Request

**To:** David Ortega (VP of Sales), Finance Leadership (CFO), Raj Patel (IT Manager)  
**From:** Security & GRC Team  
**Date:** December 4, 2026  
**Subject:** Risk Review on MailSpark AI Rollout Request (Decision Required)

### Summary
Security & GRC cannot approve the Monday rollout of MailSpark AI across Sales and Finance under its current permissions and terms. Even though the $9,600 annual subscription falls under our legacy $25,000 procurement review threshold, the access level requested carries significant operational and financial risk, especially two weeks after an $84,500 Finance BEC attempt.

### Key Concerns
1. **Supply-Chain Persistence Risk (`Mail.ReadWrite` + `offline_access`):**  
   Granting `Mail.ReadWrite` and `offline_access` across all Sales and Finance mailboxes mirrors the exact persistence method used in our November 17 BEC incident, only at department-wide scale. If MailSpark AI is compromised, an attacker would inherit persistent read/write access to vendor invoices, wire threads, and customer communications across both teams.
2. **No Independent Security Assurance:**  
   MailSpark AI is a 7-month-old startup with no SOC 2 report and no independent penetration test (with SOC 2 projected for Q3 2027). Even if we negotiate contractual reimbursement/indemnification in the event of a breach, a seed-stage startup is unlikely to have the financial reserves or cyber insurance coverage to make SilverMesa whole after a major incident.
3. **AI Model Training & Confidentiality Exposure:**  
   Their default Terms of Service allow using customer interaction data to improve their AI models unless an enterprise opt-out is negotiated. Feeding Finance invoices, vendor payment details, or customer records into third-party AI training creates confidentiality and privacy/regulatory exposure (including PCI-adjacent and state/federal privacy obligations).

### Options for Leadership

* **Option A: Switch to a Vetted Alternative or Run a Scoped Sales-Only Pilot (Recommended)**  
  Keep Finance mailboxes completely out of scope. Either evaluate an established, SOC 2 Type II-certified tool (such as Microsoft 365 Copilot within our existing M365 compliance boundary), or hold MailSpark AI until they provide: (1) a completed security questionnaire and independent penetration test, (2) a written Data Processing Addendum (DPA) with explicit AI model-training opt-out, (3) contractual breach notification and cyber-liability insurance minimums, and (4) a limited 3-to-5 user Sales-only pilot with least-privilege permissions.
* **Option B: Defer Until Full Assurance**  
  Hold onboarding until MailSpark AI completes a SOC 2 Type I/II audit and third-party penetration test.
* **Option C: Formal Executive Risk Acceptance (Not Recommended)**  
  Security advises on risk, while business leadership owns business risk. If leadership still chooses to launch Monday without these controls, RSK-003 (Critical) must be logged in the Corporate Risk Register with formal written Risk Acceptance signatures from both the VP of Sales and the CFO (as Finance Data Owner), acknowledging accountability for potential financial, operational, or privacy impacts.

### Policy Follow-Up
Regardless of the decision on MailSpark AI, GRC recommends updating `POL-TPRM-02` immediately so any SaaS or AI tool requesting Microsoft 365 API access or handling Finance/PII data goes through security review regardless of dollar cost.

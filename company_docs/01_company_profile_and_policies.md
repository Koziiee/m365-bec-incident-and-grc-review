# SilverMesa Hospitality Group — Company Profile & Existing Security Policies

## Organization Overview
* **Name:** SilverMesa Hospitality Group (Fictional Case Study Organization)
* **Headquarters:** Las Vegas, NV (~420 employees across corporate HQ, 3 regional boutique properties, and Finance/Sales offices)
* **Core Cloud Stack:** Microsoft 365 Business Premium / Entra ID, Exchange Online, SharePoint, Teams
* **Regulatory & Business Context:** Processes high-value vendor wires/ACH payments, guest credit card data (PCI-DSS scope), and employee PII.

---

## Current Security Policies (Deliberate Real-World Gaps Included)

### 1. Access Control & Authentication Policy (POL-AC-01, Last Updated: Jan 2024)
* **Section 3.1 (MFA):** *"All SilverMesa employees shall have Multi-Factor Authentication (MFA) enabled on their Microsoft 365 account."*
* **What's Missing / Reality on the Ground:**
  * Does **not** require phishing-resistant MFA (FIDO2/Passkeys) or number matching for Finance/Executive/Admin roles.
  * Does **not** restrict **where or how** a user can register a *new* MFA device (any active session from any unmanaged IP can register a new Authenticator app).
  * Conditional Access does **not** require corporate-managed/compliant devices or block high-risk sign-ins / impossible travel / foreign VPS IPs.
  * **User OAuth App Consent** is left enabled by default — any user can grant third-party unverified apps `Mail.ReadWrite` and `offline_access` permissions without IT approval.

### 2. Vendor & AI Tool Onboarding Policy (POL-TPRM-02, Last Updated: Mar 2023)
* **Section 2.1 (Software Procurement):** *"New cloud software costing over \$25,000/year requires IT Manager approval prior to purchase."*
* **What's Missing / Reality on the Ground:**
  * No policy covering **free/low-cost SaaS trials (< \$25k)** or **AI tools** requesting Microsoft 365 Graph API / inbox read-write access.
  * No mandatory pre-onboarding security questionnaire, SOC 2 verification, or AI data-training restriction ("do not train models on company emails/financial data").
  * No formal **Risk Acceptance Exception** workflow requiring executive sign-off when business leaders push to bypass review.

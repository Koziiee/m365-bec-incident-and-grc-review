# SilverMesa Hospitality Group: Company Profile & Existing Policies

## Organization Overview
* **Name:** SilverMesa Hospitality Group (Fictional Case Study Organization)
* **Headquarters:** Las Vegas, NV (~420 employees across corporate HQ, 3 regional boutique properties, and Finance/Sales offices)
* **Core Cloud Stack:** Microsoft 365 Business Premium / Entra ID, Exchange Online, SharePoint, Teams
* **Regulatory & Business Context:** Processes high-value vendor wires/ACH payments, guest credit card data (PCI-DSS scope), and employee PII.

---

## Current Security Policies (Legacy Baseline)

### 1. Access Control & Authentication Policy (POL-AC-01, Last Updated: Jan 2024)
* **Section 3.1 (MFA):** "All SilverMesa employees shall have Multi-Factor Authentication (MFA) enabled on their Microsoft 365 account."
* **Observed Gaps:**
  * Does not require phishing-resistant MFA (FIDO2/Passkeys) or number matching for Finance, Executive, or Admin accounts.
  * Does not restrict where or how a user can register a new MFA device (any active session from an unmanaged IP can enroll a new Authenticator app).
  * Conditional Access does not require corporate-managed/compliant devices or block high-risk foreign VPS sign-ins.
  * User OAuth app consent is left enabled by default, allowing standard users to grant unverified third-party apps `Mail.ReadWrite` and `offline_access` permissions without IT approval.

### 2. Vendor & AI Tool Onboarding Policy (POL-TPRM-02, Last Updated: Mar 2023)
* **Section 2.1 (Software Procurement):** "New cloud software costing over $25,000/year requires IT Manager approval prior to purchase."
* **Observed Gaps:**
  * No policy covering free or lower-cost SaaS trials (under 25k/yr) or AI tools requesting Microsoft 365 Graph API / inbox read-write access.
  * No mandatory pre-onboarding security questionnaire, SOC 2 verification, or AI data-training opt-out requirement.
  * No formal Risk Acceptance exception process requiring executive sign-off when leadership wants to bypass review.

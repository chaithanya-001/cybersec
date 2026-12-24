# Resume and technical interview preparation

## Resume-ready project (accurate description)

**Sentinel ZT – Zero Trust Security Management and Assessment Platform**  
React · FastAPI · Python · SQLite · RBAC · Security Assessment · DevSecOps

- Designed and developed a local-first security management platform with an evidence-driven Zero Trust posture assessment engine spanning 20 controls across identity, device, application, data, network, cloud and monitoring domains.
- Implemented identity-risk analysis, simulated Microsoft Entra Conditional Access assessment, asset inventory, prioritized findings and remediation tracking, authentication monitoring, alert correlation, and incident investigation workflows.
- Secured REST APIs with role-based authorization, salted password hashing, expiring server-side sessions, CSRF protection, validation, security headers and hash-chained audit records; created PDF/CSV risk and maturity reports with illustrative NIST CSF 2.0/CIS Controls mappings.
- Developed automated backend/API/database/security tests and React helper/browser tests, dependency advisory checks and local Windows deployment scripts; defined a GitHub Actions CI workflow.

Use these bullets after reviewing and running the project yourself. Do not claim live Azure/Microsoft Entra integration, deployed production services, enterprise adoption, external pen testing, or a passed GitHub CI run unless you actually complete them.

## Two-minute explanation

“I hold Microsoft SC-100 and SC-300 certifications and built Sentinel ZT to demonstrate applying Zero Trust concepts in a practical application. The React dashboard uses FastAPI and SQLite to manage an isolated simulated enterprise. The rule engine evaluates 20 controls and calculates a transparent weighted score. It identifies weaknesses in MFA readiness, privileged accounts, legacy authentication, device and network trust, Azure-style cloud resources, and Entra-style policies. Findings have stable keys, evidence, risk, owner and remediation state. Correct configuration and rerun an assessment; the rule finding resolves based on evidence, and reopens if the gap returns. The platform uses local RBAC, expiring sessions, audit integrity checks, defensive tests and exports. Azure/Entra is currently simulated or imported rather than authenticated to a real tenant; the next iteration would use least-privileged read-only APIs in a test tenant.”

## Interview questions and strong answers

1. **How does your system implement Zero Trust?** It evaluates identity and device trust, least privilege, zone isolation, session verification baseline and monitoring. It is an assessment/control-plane tool, not a network enforcement gateway. Explain the distinction between policy decision and enforcement.
2. **How is the score calculated?** For each control, pass percentage over evidence population. Weighted mean with local weights 3–5. Zero for absent evidence. Explain why the model is transparent and not official NIST maturity or compliance.
3. **Why not use CVSS?** CVSS concerns vulnerability severity with standardized metrics. Our local risk prioritization uses likelihood × impact × 4, plus transparent rule defaults and asset criticality. For production, combine standardized vulnerability severity, context and threat intelligence.
4. **How is identity risk distinct from vulnerability risk?** Identity risk combines readiness, privilege, legacy auth, review age and sign-in failure signal. It does not assert compromise. Vulnerability risk concerns individual security gaps and business impact.
5. **What does MFA readiness mean?** It is a simulated inventory flag, not verification of registration or enforcement in a real tenant. In a live adapter, retrieve verified identity/policy evidence and model exclusions/conditions explicitly.
6. **How does Conditional Access evaluation work?** Find explicitly enabled all-scope baseline rules requiring MFA, blocking legacy clients, requiring device compliance, or reauthentication without unreviewed privileged exclusions. This is simplified normalized JSON; real CA combinations and report-only evaluation are outside scope.
7. **How would you connect Entra safely?** Test tenant, dedicated app registration, minimal read-only permissions, review admin consent, secure credential storage, token handling, partial permission/error reporting and auditing. No write scopes initially; verify actual read operations before claiming integration.
8. **Why SQLite?** A single-user local demonstration gains persistence with no server install. Foreign keys, WAL, migration records and transactions. Multi-tenant/high-concurrency deployment would justify PostgreSQL and resource scoping.
9. **How does RBAC prevent frontend-only authorization?** All sensitive writes depend on backend role checks; viewer requests receive 403 regardless of UI buttons. Explain server-side session lookup and revocation.
10. **Why opaque sessions rather than JWT?** Single-server revocation and idle expiry are simple. Cookie tokens are random and stored hashed, HttpOnly limits direct JavaScript access. CSRF header binds mutations to the session. Production TLS is required.
11. **What happens after an invalid password?** Generic response, local auth event, failed-login audit and rolling throttle. Repeated failure correlation creates a defensive alert; demo ingestion is separately labeled.
12. **Describe audit integrity.** Each audit entry includes prior digest and its canonical payload hash. Verification detects edits in sequence unless a privileged attacker recomputes everything or removes a tail. External signed anchors and log shipping are next steps.
13. **How do you prevent SQL injection and XSS?** Pydantic field constraints; bound SQL values; table and column identifiers are internal constants. React renders text and no raw HTML is used for data. CSP/header defenses supplement—not replace—validation.
14. **What is the incident workflow?** Correlation produces alert; analyst acknowledges/escalates to linked incident; assigns owner and adds investigation notes; status tracks investigation, containment and resolution. It does not perform automatic containment.
15. **What is automated remediation?** The app verifies corrected configuration and updates finding state; it does not alter real systems. Analysts record manual remediation evidence and risk decisions.
16. **How would an AI recommendation component work?** Current fallback deterministic evidence-to-recommendation rules. A future model can summarize approved evidence with human review, no privileged actions, redaction and prompt-injection defenses.
17. **How did you test it?** Describe the specific API, RBAC, CSRF, database, session, audit, assessment, import, export and UI tests. Cite actual counts in validation, distinguish environment from Windows.
18. **How do you map controls to frameworks?** Selected NIST CSF categories and CIS control groups; this is a limited crosswalk. Full compliance would require all applicable safeguards, evidence and independent assessment.
19. **What are the biggest remaining risks?** Local HTTP, no app MFA/SSO, no tenant segmentation, SQLite privileges, no external audit anchoring, simple rules, future live integrations, no independent penetration test.
20. **How does this align with SC-100 and SC-300?** SC-100 informs architecture, risk tradeoffs, Zero Trust, governance and monitoring; SC-300 informs identity governance, privileged access, Conditional Access and authentication strategy. The demo operationalizes selected concepts while maintaining transparent boundaries.

## Five-minute demonstration script

- Sign in and identify latest real simulation score, high risks and auth activity.
- Open Identity: explain MFA readiness and risk factors, perform an access review.
- Edit a vulnerable simulated identity or cloud policy and rerun assessment; show a verified resolved finding and new snapshot.
- Simulate three failures for one fictional account; show alert, create incident, add note and update status.
- Export actual executive PDF and risk CSV; explain illustrative mapping.
- Discuss test results, defensive controls, local-only limits and next roadmap steps.

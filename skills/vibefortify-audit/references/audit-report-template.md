# Security Audit Report Template

Use this template when delivering a formal pre-deployment or stakeholder security audit report.

```markdown
# SECURITY AUDIT REPORT

- **Application:** [Application Name]
- **Scope / Commit:** [Repo URL / Branch / Commit SHA]
- **Audit Date:** [YYYY-MM-DD]
- **Auditor:** [Name / Team]
- **Classification:** CONFIDENTIAL

---

## 1. Executive Summary

[Application Name] was reviewed against the OWASP Top 10, OWASP API Security Top 10, and the VibeFortify 85-Point Backend Security Standard across authentication, authorization, file handling, database/RLS, infrastructure, SSRF/webhooks, and modern stack boundaries.

### Findings Summary

| Severity | Count | SLA / Target Remediation |
| :--- | :---: | :--- |
| Critical | [X] | Immediate — block production deployment |
| High | [X] | Fix before release / within 7 days |
| Medium | [X] | Fix within 30 days |
| Low / Informational | [X] | Next hardening sprint |

- **25-Point Quick Triage Score:** [X] / 25
- **Overall Risk Rating:** [CRITICAL | HIGH | MEDIUM | LOW]
- **Deployment Verdict:** [BLOCK DEPLOYMENT | FIX FIRST | SAFE]

---

## 2. Detailed Findings

### [CRITICAL] [Finding Title] — [OWASP Category]

- **Location:** `path/to/file.ts:42-58`
- **Status:** Open
- **Attack Vector:** [Concrete exploit path step-by-step]
- **Impact:** [Data exposure, account takeover, privilege escalation, or financial/availability impact]

**Vulnerable Code:**
```ts
// Exact excerpt from codebase
```

**Recommended Fix:**
```ts
// Drop-in hardened replacement code
```

**Verification:**
- [Exact test case or command proving the fix blocks exploitation]

---

*(Repeat for all Critical, High, Medium, and Low findings.)*

---

## 3. Prioritized Remediation Roadmap

### Phase 1: Release Blockers (Critical)
- [ ] [Finding #1 — file/area]
- [ ] [Finding #2 — file/area]

### Phase 2: High-Priority Hardening
- [ ] [Finding #3 — file/area]

### Phase 3: Defense-in-Depth & Hygiene (Medium / Low)
- [ ] [Finding #4 — file/area]

---

## 4. Verification & Re-Test Plan

1. Apply Phase 1 & Phase 2 fixes in dedicated PRs.
2. Add automated negative security tests covering every confirmed finding (IDOR, mass assignment, auth bypass, RLS isolation, rate limits).
3. Run dependency CVE audit (`npm audit --audit-level=high`), secret scan (`gitleaks`), and re-verify the 25-point triage checklist before deployment.
```

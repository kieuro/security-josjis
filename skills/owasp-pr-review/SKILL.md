---
name: owasp-pr-review
description: >-
  Performs fast, high-signal OWASP Top 10 (all editions: 2004-2025) security
  reviews scoped to git diffs, staged changes, commits, or pull requests. Use
  this skill when the user asks to security-review a PR, check a git diff for
  vulnerabilities, or gate a merge for OWASP security regressions.
---

# OWASP Pull Request & Diff Security Review

Deliver a fast, surgical security review of code changes mapped across all OWASP Top 10 editions (`2004`–`2025`). Prioritize high-confidence, actionable issues introduced or exposed by the diff—avoid noisy style nits.

## Step 1: Collect Diff & Surrounding Context

1. Obtain the exact change set (`git diff`, `git diff --staged`, or `git diff <base>...HEAD`).
2. List all modified, added, and deleted files.
3. For every security-relevant hunk, read the **full surrounding function, route registration, middleware stack, and schema** so upstream auth, validation, or error-handling guards are never misread.

## Step 2: Classify Touched Attack Surfaces

Consult [pr-diff-checklist.md](./references/pr-diff-checklist.md) and map each changed file to its risk surfaces:
- Routes, controllers, GraphQL resolvers, auth middleware (`A01`, `A07`, `A06`)
- Database/ORM queries, shell calls, HTML/template rendering, dynamic imports (`A05` / XSS / SQLi / CMDi)
- Outbound HTTP/webhook clients & redirect handlers (`A01` / SSRF `A10:2021` / Open Redirect `A10:2013`)
- Crypto, TLS config, cookies, CORS, XML parsers, debug flags (`A02` / XXE, `A04`)
- Deserializers, object merges, webhook signature checks, `<script>` tags (`A08`)
- `package.json`, lockfiles, `requirements.txt`, `Dockerfile`, `.github/workflows/*` (`A03`, `A08`)
- Log statements and `try/catch`/`except`/error handlers (`A09`, `A10`)

## Step 3: Optional Fast Script Verification on Changed Files

If `owasp-security-audit` scripts are co-installed in the workspace/plugin, run `pre_scan.py` (and `supply_chain_check.py` if dependency/Docker/CI files changed) specifically on the touched files as a quick cross-check. Verify every hit manually in context before reporting.

## Step 4: Apply Strict PR Signal Filter

Report a finding only if:
1. It is introduced, worsened, or newly exposed by the diff (clearly label pre-existing issues if noted separately).
2. You have traced the concrete exploitability or misconfiguration in surrounding code.
3. You provide a direct, minimal fix patch or clear remediation instruction.

## Step 5: Deliver Structured PR Review

Format the response using [pr-review-template.md](./resources/pr-review-template.md) with:
- Clear **Security Verdict**: `Approve`, `Approve with Minor Hardening Notes`, or `Request Changes`.
- Concise findings ordered by severity (`Critical` → `Low`) with `file:line`, CWE, cross-edition OWASP tags, concise exploit impact, and exact suggested fix.
- If the user requests CI export (SARIF 2.1.0 / JSON), emit verified findings via `report_builder.py`.

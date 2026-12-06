# OWASP Top 10 Security Audit Report

- **Target**: `<project-or-path>`
- **Audit Date**: `<YYYY-MM-DD>`
- **OWASP Editions**: `All Editions (2004–2025)`
- **Scope**: `<languages, frameworks, directories inspected>`

## Executive Summary

Summarize overall security posture, top systemic risks, and immediate remediation priorities.

| Severity | Count |
| :--- | :---: |
| Critical | 0 |
| High | 0 |
| Medium | 0 |
| Low | 0 |
| **Total** | **0** |

## OWASP Top 10 Cross-Edition Coverage Summary

| Canonical (2025) | Historical Editions | Findings |
| :--- | :--- | :---: |
| A01:2025 Broken Access Control | A01/A10:2021, A5:2017, A4/A7/A8/A10:2013, A4/A5/A8/A10:2010, A4/A5/A10:2007, A2:2004 | 0 |
| A02:2025 Security Misconfiguration | A05:2021, A4/A6:2017, A5:2013, A6:2010, A6:2007, A10:2004 | 0 |
| A03:2025 Software Supply Chain Failures | A06:2021, A9:2017, A9:2013 | 0 |
| A04:2025 Cryptographic Failures | A02:2021, A3:2017, A6:2013, A7/A9:2010, A8/A9:2007, A8:2004 | 0 |
| A05:2025 Injection | A03:2021, A1/A7:2017, A1/A3:2013, A1/A2:2010, A1/A2/A3:2007, A1/A4/A5/A6:2004 | 0 |
| A06:2025 Insecure Design | A04:2021, A9:2004 | 0 |
| A07:2025 Authentication Failures | A07:2021, A2:2017, A2:2013, A3:2010, A7:2007, A3:2004 | 0 |
| A08:2025 Software or Data Integrity Failures | A08:2021, A8:2017 | 0 |
| A09:2025 Security Logging and Alerting Failures | A09:2021, A10:2017 | 0 |
| A10:2025 Mishandling of Exceptional Conditions | A6:2007, A7:2004 | 0 |

## Detailed Findings

### [FINDING-001] `<Title>`

- **Severity**: `Critical | High | Medium | Low`
- **OWASP Mapping**: `A05:2025 | A03:2021 | A1:2017 | A1:2013 | A1:2010 | A2:2007 | A6:2004`
- **CWE**: `CWE-89`
- **Location**: `<path/to/file>:<line>`

**Evidence & Attack Trace**
Describe the exact untrusted input source, missing validation/control, and vulnerable sink.

**Impact**
Describe concrete security blast radius.

**Remediation**
Provide concrete code/config patch guidance and verification test criteria.

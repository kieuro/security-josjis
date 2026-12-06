# OWASP Top 10 Complete Cross-Edition Crosswalk (2004–2025)

This guide maps all seven official **OWASP Top 10 Web Application** editions (`2004`, `2007`, `2010`, `2013`, `2017`, `2021`, `2025`) to the unified ten-domain audit structure (`A01`–`A10`) so audits satisfy modern and legacy compliance requirements simultaneously.

## Master Cross-Year Mapping Matrix

| Canonical Domain (2025) | 2021 | 2017 | 2013 | 2010 | 2007 | 2004 |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **A01:2025** Broken Access Control | **A01:2021** Broken Access Control<br>**A10:2021** SSRF | **A5:2017** Broken Access Control | **A4:2013** IDOR<br>**A7:2013** Missing Function Level Access Control<br>**A8:2013** CSRF<br>**A10:2013** Unvalidated Redirects & Forwards | **A4:2010** IDOR<br>**A5:2010** CSRF<br>**A8:2010** Failure to Restrict URL Access<br>**A10:2010** Unvalidated Redirects & Forwards | **A4:2007** IDOR<br>**A5:2007** CSRF<br>**A10:2007** Failure to Restrict URL Access | **A2:2004** Broken Access Control |
| **A02:2025** Security Misconfiguration | **A05:2021** Security Misconfiguration | **A4:2017** XXE<br>**A6:2017** Security Misconfiguration | **A5:2013** Security Misconfiguration | **A6:2010** Security Misconfiguration | **A6:2007** Information Leakage & Improper Error Handling | **A10:2004** Insecure Configuration Management |
| **A03:2025** Software Supply Chain Failures | **A06:2021** Vulnerable and Outdated Components | **A9:2017** Using Components with Known Vulnerabilities | **A9:2013** Using Components with Known Vulnerabilities | — | — | — |
| **A04:2025** Cryptographic Failures | **A02:2021** Cryptographic Failures | **A3:2017** Sensitive Data Exposure | **A6:2013** Sensitive Data Exposure | **A7:2010** Insecure Cryptographic Storage<br>**A9:2010** Insufficient Transport Layer Protection | **A8:2007** Insecure Cryptographic Storage<br>**A9:2007** Insecure Communications | **A8:2004** Insecure Storage |
| **A05:2025** Injection | **A03:2021** Injection | **A1:2017** Injection<br>**A7:2017** Cross-Site Scripting (XSS) | **A1:2013** Injection<br>**A3:2013** Cross-Site Scripting (XSS) | **A1:2010** Injection<br>**A2:2010** Cross-Site Scripting (XSS) | **A1:2007** XSS<br>**A2:2007** Injection Flaws<br>**A3:2007** Malicious File Execution | **A1:2004** Unvalidated Input<br>**A4:2004** XSS<br>**A5:2004** Buffer Overflow<br>**A6:2004** Injection Flaws |
| **A06:2025** Insecure Design | **A04:2021** Insecure Design | — | — | — | — | **A9:2004** Application Denial of Service |
| **A07:2025** Authentication Failures | **A07:2021** Identification and Authentication Failures | **A2:2017** Broken Authentication | **A2:2013** Broken Authentication and Session Management | **A3:2010** Broken Authentication and Session Management | **A7:2007** Broken Authentication and Session Management | **A3:2004** Broken Authentication and Session Management |
| **A08:2025** Software or Data Integrity Failures | **A08:2021** Software and Data Integrity Failures | **A8:2017** Insecure Deserialization | — | — | — | — |
| **A09:2025** Security Logging and Alerting Failures | **A09:2021** Security Logging and Monitoring Failures | **A10:2017** Insufficient Logging & Monitoring | — | — | — | — |
| **A10:2025** Mishandling of Exceptional Conditions | — | — | — | — | **A6:2007** Information Leakage & Improper Error Handling | **A7:2004** Improper Error Handling |

## Preserved Historical Risks (Sub-Topic Crosswalk)

Certain risks had dedicated standalone categories in earlier editions before being merged into broader domains. Always tag them with their specific historical edition IDs when detected:

| Specific Vulnerability Class | Primary CWE | 2025 | 2021 | 2017 | 2013 | 2010 | 2007 | 2004 |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **SSRF** | CWE-918 | A01:2025 | A10:2021 | — | — | — | — | — |
| **CSRF** | CWE-352 | A01:2025 | A01:2021 | A5:2017 | A8:2013 | A5:2010 | A5:2007 | A2:2004 |
| **IDOR** | CWE-639 | A01:2025 | A01:2021 | A5:2017 | A4:2013 | A4:2010 | A4:2007 | A2:2004 |
| **Open Redirect** | CWE-601 | A01:2025 | A01:2021 | A5:2017 | A10:2013 | A10:2010 | — | — |
| **XXE** | CWE-611 | A02:2025 | A05:2021 | A4:2017 | A5:2013 | — | — | — |
| **Cross-Site Scripting (XSS)** | CWE-79 | A05:2025 | A03:2021 | A7:2017 | A3:2013 | A2:2010 | A1:2007 | A4:2004 |
| **Malicious File Execution (LFI/RFI)** | CWE-98 | A05:2025 | A03:2021 | A1:2017 | A1:2013 | A1:2010 | A3:2007 | A1:2004 |
| **Buffer Overflow / Memory Unsafe** | CWE-120 | A05:2025 | A03:2021 | A1:2017 | A1:2013 | A1:2010 | A2:2007 | A5:2004 |
| **Application DoS / ReDoS** | CWE-400 | A06:2025 | A04:2021 | — | — | — | — | A9:2004 |
| **Insecure Deserialization** | CWE-502 | A08:2025 | A08:2021 | A8:2017 | — | — | — | — |
| **Improper Error Handling / Fail-Open** | CWE-703 | A10:2025 | — | — | — | — | A6:2007 | A7:2004 |

## Edition Selection Guidance

- **`--edition all` (Recommended)**: Emits the canonical `2025` ID alongside every applicable historical edition ID for full audit traceability.
- **`--edition 2021` or `--edition 2017`**: Useful when reporting against legacy SOC 2, PCI-DSS, or customer security questionnaires that still reference 2021 or 2017 IDs.
- **`--edition 2013` / `2010` / `2007` / `2004`**: Useful when comparing historical pentest baselines or verifying legacy vulnerability trackers.

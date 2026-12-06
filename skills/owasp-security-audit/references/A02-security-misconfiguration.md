# A02 — Security Misconfiguration (Including XXE & Information Leakage)

## Cross-Edition Mapping
- **2025**: `A02:2025` Security Misconfiguration
- **2021**: `A05:2021` Security Misconfiguration
- **2017**: `A6:2017` Security Misconfiguration, `A4:2017` XML External Entities (XXE)
- **2013**: `A5:2013` Security Misconfiguration
- **2010**: `A6:2010` Security Misconfiguration
- **2007**: `A6:2007` Information Leakage and Improper Error Handling
- **2004**: `A10:2004` Insecure Configuration Management

## Primary CWEs
`CWE-16` (Configuration), `CWE-611` (XXE), `CWE-1004` (Sensitive Cookie Without HttpOnly), `CWE-614` (Sensitive Cookie Without Secure), `CWE-942` (Overly Permissive CORS), `CWE-215` (Debug Info Exposure), `CWE-250` (Unnecessary Privileges)

## What to Hunt For
1. **Debug & Development Flags in Production**: `DEBUG = True` (Django), `app.run(debug=True)` (Flask), exposed `/swagger`, `/graphql` playground, `/actuator` endpoints, or source maps served in production builds.
2. **XML External Entities (XXE — `A02:2025` / `A05:2021` / `A4:2017`)**: XML parsers (`DocumentBuilderFactory`, `SAXParserFactory`, `XMLInputFactory`, `lxml.etree`, `xml.etree`, `libxmljs`) allowing external DTDs or entity expansion on untrusted XML/SVG/DOCX uploads.
3. **Permissive CORS**: `Access-Control-Allow-Origin: *` combined with credentials or dynamic `origin: true` reflection on authenticated APIs.
4. **Insecure Cookies & Missing Security Headers**: Session cookies missing `HttpOnly`, `Secure`, or `SameSite`; missing `Content-Security-Policy`, `Strict-Transport-Security`, `X-Content-Type-Options: nosniff`, `X-Frame-Options` / `frame-ancestors`.
5. **Container, Cloud & IaC Misconfiguration**: Dockerfiles running as `root` without `USER`, privileged K8s pods (`privileged: true`, `allowPrivilegeEscalation: true`), publicly exposed S3/GCS buckets, overly broad IAM wildcards (`"Action": "*"`), database ports bound to `0.0.0.0`.
6. **Default Accounts & Directory Listing**: Default admin passwords, sample routes left enabled, or static file servers with directory indexing enabled.

## Polyglot Vulnerable Signals

```ts
app.use(cors({ origin: true, credentials: true }));
res.cookie('sid', token, { httpOnly: false, secure: false });
```

```python
app.run(host="0.0.0.0", port=5000, debug=True)

parser = etree.XMLParser(resolve_entities=True, load_dtd=True)
doc = etree.fromstring(untrusted_xml, parser=parser)
```

```java
DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
Document doc = factory.newDocumentBuilder().parse(inputStream);
```

```dockerfile
FROM node:latest
WORKDIR /app
COPY . .
CMD ["node", "server.js"]
```

## False-Positive Exclusions
- `debug=True` strictly gated behind verified local-dev entrypoints or non-production `settings_dev.py` never referenced by production deployment manifests.
- Public read-only static assets or intentionally open unauthenticated APIs using `Access-Control-Allow-Origin: *` with `credentials: false`.
- XML parsers configured with `disallow-doctype-decl`, `external-general-entities = false`, `external-parameter-entities = false`, or Python's `defusedxml`.

## Verification Criteria
- Inspect actual deployment files (`Dockerfile`, `docker-compose.yml`, K8s manifests, `.env.example`, framework config modules) to confirm which settings reach production.
- For XXE, trace untrusted XML input into parser initialization and verify whether DTD/external entity features are explicitly disabled.

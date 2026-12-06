# A05 — Injection (Including XSS, Malicious File Execution & Unvalidated Input)

## Cross-Edition Mapping
- **2025**: `A05:2025` Injection
- **2021**: `A03:2021` Injection
- **2017**: `A1:2017` Injection, `A7:2017` Cross-Site Scripting (XSS)
- **2013**: `A1:2013` Injection, `A3:2013` Cross-Site Scripting (XSS)
- **2010**: `A1:2010` Injection, `A2:2010` Cross-Site Scripting (XSS)
- **2007**: `A1:2007` Cross-Site Scripting (XSS), `A2:2007` Injection Flaws, `A3:2007` Malicious File Execution
- **2004**: `A1:2004` Unvalidated Input, `A4:2004` Cross-Site Scripting, `A5:2004` Buffer Overflow, `A6:2004` Injection Flaws

## Primary CWEs
`CWE-89` (SQL Injection), `CWE-78` (OS Command Injection), `CWE-79` (XSS), `CWE-94` (Code Injection), `CWE-943` (NoSQL Injection), `CWE-1336` (SSTI), `CWE-98` (Malicious File Execution / RFI / LFI), `CWE-90` (LDAP Injection), `CWE-120` (Buffer Overflow), `CWE-20` (Improper Input Validation)

## What to Hunt For
1. **SQL & ORM Injection**: String concatenation, template literals, or `f-strings` / `fmt.Sprintf` passed to `query()`, `execute()`, `$queryRawUnsafe`, `raw()`, `Statement.executeQuery()`, or dynamic `ORDER BY` / column names without strict allowlists.
2. **NoSQL Injection**: Passing raw parsed JSON objects (`req.body`) directly into MongoDB `$where`, `$regex`, `findOne({ username: req.body.user })` enabling operator injection (`{ "$ne": null }`).
3. **OS Command & Code Injection**: User input reaching `exec`, `execSync`, `spawn(..., { shell: true })`, `os.system`, `subprocess.run(..., shell=True)`, `eval`, `new Function`, `Runtime.getRuntime().exec`, or `exec.Command("sh", "-c", ...)`.
4. **Cross-Site Scripting (XSS — `A05:2025` / `A03:2021` / `A7:2017` / `A3:2013`)**: Unsanitized user data rendered via `dangerouslySetInnerHTML`, `innerHTML`, `document.write`, `v-html`, Jinja2 `|safe`, `Markup()`, `template.HTML()`, `javascript:` URLs in `href`/`src`.
5. **Server-Side Template Injection (SSTI)**: Passing user-controlled strings as the template source itself (`jinja2.Template(user_input).render()`, `ejs.render(user_input)`, Freemarker/Velocity string templates).
6. **Malicious File Execution (`A3:2007`) & Dynamic Includes**: Dynamic `require(userPath)`, `importlib.import_module(userInput)`, PHP `include`/`require`, or executing uploaded files from writable upload directories.
7. **Memory-Unsafe / Native Interop Sinks (`A5:2004`)**: Unbounded copies or unsafe FFI/CGO/JNI buffers in native extensions (`strcpy`, `sprintf`, `memcpy` with untrusted length).

## Polyglot Vulnerable Signals

```ts
const rows = await db.query(`SELECT * FROM users WHERE email = '${req.query.email}'`);
exec(`convert ${req.body.filename} output.png`);
return <div dangerouslySetInnerHTML={{ __html: userBio }} />;
```

```python
cursor.execute(f"SELECT * FROM accounts WHERE id = {account_id}")
subprocess.run(f"tar -czf backup.tar.gz {folder}", shell=True)
return jinja2.Template(user_template).render()
```

```go
query := fmt.Sprintf("SELECT id FROM items WHERE name = '%s'", r.URL.Query().Get("q"))
rows, err := db.Query(query)
```

```java
Statement stmt = conn.createStatement();
ResultSet rs = stmt.executeQuery("SELECT * FROM users WHERE name = '" + name + "'");
```

## False-Positive Exclusions
- Parameterized queries using bound placeholders (`$1`, `?`, `%s` passed as tuple argument to `cursor.execute(sql, (val,))`, Prisma tagged `Prisma.sql`, JPA `setParameter`).
- HTML sanitized immediately before rendering with a verified sanitizer (`DOMPurify.sanitize` with safe config, Bleach/nh3) without bypassing attribute contexts (`href`).
- Dynamic identifiers (`ORDER BY` column, table name) explicitly mapped through a static hardcoded allowlist dictionary before interpolation.

## Verification Criteria
- Prove attacker control from HTTP/external source to the interpreter sink without intervening parameterization, strict allowlist, or context-appropriate output encoding.

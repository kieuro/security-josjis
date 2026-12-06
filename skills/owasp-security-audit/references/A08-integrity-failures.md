# A08 — Software or Data Integrity Failures (Including Insecure Deserialization)

## Cross-Edition Mapping
- **2025**: `A08:2025` Software or Data Integrity Failures
- **2021**: `A08:2021` Software and Data Integrity Failures
- **2017**: `A8:2017` Insecure Deserialization
- **2013 / 2010 / 2007 / 2004**: — *(introduced as Insecure Deserialization in 2017 and expanded in 2021/2025)*

## Primary CWEs
`CWE-502` (Deserialization of Untrusted Data), `CWE-345` (Insufficient Verification of Data Authenticity), `CWE-829` (Inclusion of Functionality from Untrusted Control Sphere), `CWE-915` (Prototype Pollution / Dynamic Attribute Modification), `CWE-494` (Download of Code Without Integrity Check), `CWE-353` (Missing Support for Integrity Check)

## What to Hunt For
1. **Insecure Deserialization (`A08:2025` / `A08:2021` / `A8:2017`)**:
   - Python: `pickle.loads`, `pickle.load`, `yaml.load(..., Loader=yaml.Loader)` or `yaml.unsafe_load`, `marshal.loads`, `shelve`, `jsonpickle.decode`.
   - Java: `ObjectInputStream.readObject`, Jackson `enableDefaultTyping()` / `activateDefaultTyping` with polymorphic base types, XStream without allowlist, SnakeYAML `new Yaml().load(...)` without `SafeConstructor`.
   - JS/TS: `node-serialize`, `serialize-javascript` evaluated via `eval`, `js-yaml` `load` with unsafe schema.
   - PHP/Ruby/.NET: `unserialize()`, `Marshal.load`, `BinaryFormatter`.
2. **Prototype Pollution (JS/TS)**: Recursive object merges (`deepMerge(target, req.body)`), dynamic property assignment (`obj[a][b] = val`) without blocking `__proto__`, `constructor`, and `prototype`.
3. **Unverified Webhooks, Callbacks & Client State**: Accepting Stripe/GitHub/payment webhooks without HMAC signature + timestamp replay verification; trusting unsigned client-side cookies/hidden fields/serialized state objects.
4. **Missing Subresource Integrity (SRI) & Unsigned Code Loads**: External CDN `<script src="https://...">` or `<link rel="stylesheet" href="https://...">` without `integrity="sha384-..."` and `crossorigin="anonymous"`; auto-updaters or plugins downloaded over HTTP or without cryptographic signature verification.

## Polyglot Vulnerable Signals

```python
session_data = pickle.loads(base64.b64decode(request.cookies["session"]))
config = yaml.load(raw_upload, Loader=yaml.FullLoader)
```

```ts
function merge(target: Record<string, any>, source: Record<string, any>) {
  for (const key in source) {
    if (typeof source[key] === 'object' && source[key] !== null) {
      target[key] = merge(target[key] || {}, source[key]);
    } else {
      target[key] = source[key];
    }
  }
  return target;
}
```

```java
ObjectInputStream ois = new ObjectInputStream(request.getInputStream());
Object obj = ois.readObject();
```

```html
<script src="https://cdn.example.invalid/lib.min.js"></script>
```

## False-Positive Exclusions
- `yaml.safe_load()` (Python) or `new Yaml(new SafeConstructor(...))` (Java) or standard `JSON.parse()` without `reviver` code execution.
- `ObjectInputStream` strictly protected by an explicit allowlist `ObjectInputFilter` permitting only simple data transfer classes.
- Deserializing data authenticated with a verified HMAC/AEAD tag under a server-only key before deserialization.

## Verification Criteria
- Confirm whether attacker-controlled bytes reach a deserializer, dynamic merge, webhook handler, or remote code loader without cryptographic authenticity checks or safe allowlists.

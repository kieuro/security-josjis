# Go Syntax and Style

Baseline: `gofmt` (tabs for indentation), Effective Go, `go vet`, and `staticcheck` / `golangci-lint`.

## Naming and structure

| Construct | Convention | Example |
| :--- | :--- | :--- |
| Exported identifiers | `PascalCase` | `VerifyToken`, `AuditReport` |
| Unexported identifiers | `camelCase` | `parseHeader`, `maxBodyBytes` |
| Package names | Short, lowercase, single word (no underscores) | `auth`, `policy`, `store` |
| Acronyms | Consistent casing (`ID`, `URL`, `HTTP`, `JSON`) | `userID`, `ParseURL`, `httpClient` |
| Interfaces | Small, behavior-named (`-er` for single method) | `Reader`, `TokenVerifier` |

## Idiomatic syntax rules

- Accept `context.Context` as the first parameter (`ctx context.Context`) on every I/O, DB, RPC, and handler helper function. Do not store contexts inside structs.
- Check every returned `error` immediately and return early (`if err != nil { return fmt.Errorf("load user %s: %w", id, err) }`).
- Avoid `panic` in library and request-handling code; reserve `panic` for unrecoverable programmer bugs at startup.
- Use `defer` immediately after acquiring a resource (`defer rows.Close()`, `defer mu.Unlock()`, `defer file.Close()`).
- Keep error messages lowercase without trailing punctuation (`errors.New("invalid token")`).
- Declare small consumer-side interfaces rather than large provider-side interfaces.
- Configure explicit timeouts (`Timeout`, `ReadHeaderTimeout`, `IdleTimeout`) on `http.Server` and `http.Client`.

## Security-first syntax

- Never ignore errors on auth, validation, crypto, or transaction calls (`_ = verifyAuth(r)` is forbidden).
- Use `crypto/rand` (never `math/rand`) for tokens, keys, and nonces, and `crypto/subtle.ConstantTimeCompare` for secret comparison.
- Keep `tls.Config{MinVersion: tls.VersionTLS12}` and never set `InsecureSkipVerify: true` in production code.
- Use bound SQL parameters (`$1`, `?`) instead of `fmt.Sprintf` in queries, and pass arguments separately to `exec.Command` without `sh -c`.

## Preferred example

```go
package auth

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
)

type Invoice struct {
	ID     string
	Amount int64
}

func GenerateToken(numBytes int) (string, error) {
	if numBytes < 16 {
		return "", errors.New("token length must be at least 16 bytes")
	}
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("read random bytes: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func ConstantTimeEquals(a, b string) bool {
	if len(a) == 0 || len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func FindInvoice(ctx context.Context, db *sql.DB, id, tenantID string) (*Invoice, error) {
	var inv Invoice
	err := db.QueryRowContext(
		ctx,
		"SELECT id, amount FROM invoices WHERE id = $1 AND tenant_id = $2",
		id,
		tenantID,
	).Scan(&inv.ID, &inv.Amount)
	if err != nil {
		return nil, fmt.Errorf("query invoice %s: %w", id, err)
	}
	return &inv, nil
}
```

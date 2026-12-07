# Java and Kotlin Syntax and Style

Baseline: Google Java Style / Checkstyle (2 or 4 spaces per project config, Java 17+ features) and Official Kotlin Coding Conventions (4-space indent, ktlint / detekt).

## Naming and structure

| Construct | Convention | Example |
| :--- | :--- | :--- |
| Packages | Lowercase dot-separated | `com.example.billing` |
| Classes, interfaces, records, enums | `PascalCase` | `InvoiceService`, `OrderDto` |
| Methods, parameters, local variables | `camelCase` | `findByTenant`, `retryCount` |
| Static constants | `UPPER_SNAKE_CASE` | `MAX_PAGE_SIZE` |

## Idiomatic Java rules

- Prefer `record` for immutable DTOs and value objects, and `final` fields on service classes with constructor injection.
- Use `try-with-resources` for every `AutoCloseable` (`Connection`, `PreparedStatement`, `InputStream`, `Stream`).
- Return `Optional<T>` for absent query results instead of returning `null` from repository or service methods; never pass `Optional` as a method parameter.
- Never catch `Exception` or `Throwable` and ignore it; catch specific exceptions and translate them cleanly at API boundaries.
- Use `List.of()`, `Set.of()`, and `Map.of()` for immutable collections, and avoid wildcard imports (`import java.util.*;`).

## Idiomatic Kotlin rules

- Default to `val` over `var` and immutable collections (`List`, `Map`, `Set`) in public signatures.
- Embrace non-null types; avoid the `!!` operator in production code and handle nulls via `?.`, `?: return`, or `requireNotNull(...)` with clear messages.
- Use `data class` for DTOs, `sealed interface` / `sealed class` for exhaustive `when` branching, and `.use { ... }` for closeable resources.
- Prefer expression bodies only for concise single-expression functions; use block bodies with explicit return types on public APIs.

## Security-first syntax

- Always bind request DTOs (`record UpdateProfileRequest(...)` / `data class`) with Bean Validation (`@Valid`) rather than binding JPA entities directly in controllers.
- Use `PreparedStatement` or JPA named parameters (`:id`), never string concatenation in SQL or JPQL.
- Disable DTDs and external entities on `DocumentBuilderFactory` / `SAXParserFactory` before parsing XML.
- Use `SecureRandom` and `MessageDigest.isEqual` for tokens and digests, and avoid Java `ObjectInputStream` on untrusted bytes.

## Preferred examples

Java:

```java
package com.example.orders;

import java.security.MessageDigest;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.Optional;

public final class OrderRepository {
    public record OrderView(long id, String status) {}

    public Optional<OrderView> findOrder(Connection conn, long orderId, String tenantId) throws SQLException {
        String sql = "SELECT id, status FROM orders WHERE id = ? AND tenant_id = ?";
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setLong(1, orderId);
            ps.setString(2, tenantId);
            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) {
                    return Optional.empty();
                }
                return Optional.of(new OrderView(rs.getLong("id"), rs.getString("status")));
            }
        }
    }

    public static boolean constantTimeEquals(String provided, String expected) {
        if (provided == null || expected == null) {
            return false;
        }
        return MessageDigest.isEqual(
            provided.getBytes(StandardCharsets.UTF_8),
            expected.getBytes(StandardCharsets.UTF_8)
        );
    }
}
```

Kotlin:

```kotlin
package com.example.orders

sealed interface AccessResult {
    data object Allowed : AccessResult
    data class Denied(val reason: String) : AccessResult
}

data class UpdateProfileRequest(
    val displayName: String,
    val bio: String,
)

fun authorizeTenant(actorTenantId: String?, resourceTenantId: String): AccessResult {
    if (actorTenantId.isNullOrBlank()) {
        return AccessResult.Denied("missing tenant")
    }
    return if (actorTenantId == resourceTenantId) {
        AccessResult.Allowed
    } else {
        AccessResult.Denied("tenant mismatch")
    }
}
```

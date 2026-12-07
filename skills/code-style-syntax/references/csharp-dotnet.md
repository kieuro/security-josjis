# C# and .NET Syntax and Style

Baseline: Official .NET C# Coding Conventions (4-space indent, Allman braces, C# 12+), `<Nullable>enable</Nullable>`, Roslyn analyzers (`dotnet format`).

## Naming and structure

| Construct | Convention | Example |
| :--- | :--- | :--- |
| Namespaces, classes, records, structs, methods, properties | `PascalCase` | `InvoiceService`, `GetOrderAsync` |
| Interfaces | `IPascalCase` | `IOrderRepository` |
| Private instance fields | `_camelCase` | `_dbContext`, `_logger` |
| Parameters and local variables | `camelCase` | `tenantId`, `cancellationToken` |
| Async methods | Suffix with `Async` | `FindInvoiceAsync` |

## Idiomatic syntax rules

- Enable nullable reference types (`<Nullable>enable</Nullable>`) and avoid the null-forgiving operator (`!`) unless an invariant is proven immediately above.
- Use `sealed record` for immutable DTOs and request/response contracts, and primary constructors or constructor dependency injection for services.
- Pass `CancellationToken cancellationToken` to every async I/O method and forward it down to EF Core and `HttpClient`.
- Never block on async code with `.Result` or `.Wait()`; use `await` end to end.
- Use `using var` declarations for `IDisposable` / `IAsyncDisposable` resources (`SqlCommand`, streams, `HttpResponseMessage`).
- Prefer pattern matching (`is null`, `is not null`, `switch` expressions) and guard clauses (`ArgumentException.ThrowIfNullOrWhiteSpace`).

## Security-first syntax

- Use EF Core LINQ or `FromSqlInterpolated` (never `FromSqlRaw` with string interpolation) and `SqlParameter` for ADO.NET queries.
- Bind explicit request `record` DTOs in ASP.NET Core controllers/minimal APIs instead of binding EF entities directly (prevents over-posting/mass assignment).
- Use `RandomNumberGenerator.GetBytes()` for tokens and `CryptographicOperations.FixedTimeEquals()` for secret checks.
- Never use `BinaryFormatter` or `TypeNameHandling.All` in Newtonsoft.Json; prefer `System.Text.Json`.

## Preferred example

```csharp
using System.Security.Cryptography;
using System.Text;
using Microsoft.EntityFrameworkCore;

namespace Billing.Invoices;

public sealed record InvoiceDto(Guid Id, long AmountCents);

public sealed class InvoiceService(AppDbContext dbContext)
{
    private readonly AppDbContext _dbContext = dbContext;

    public async Task<InvoiceDto?> GetInvoiceAsync(
        Guid invoiceId,
        Guid tenantId,
        CancellationToken cancellationToken)
    {
        return await _dbContext.Invoices
            .AsNoTracking()
            .Where(i => i.Id == invoiceId && i.TenantId == tenantId)
            .Select(i => new InvoiceDto(i.Id, i.AmountCents))
            .FirstOrDefaultAsync(cancellationToken);
    }

    public static bool ConstantTimeEquals(string provided, string expected)
    {
        if (string.IsNullOrEmpty(provided) || string.IsNullOrEmpty(expected))
        {
            return false;
        }
        return CryptographicOperations.FixedTimeEquals(
            Encoding.UTF8.GetBytes(provided),
            Encoding.UTF8.GetBytes(expected));
    }
}
```

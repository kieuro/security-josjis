# PHP and Laravel Syntax and Style

Baseline: PSR-12 / PER Coding Style 2.0 (4-space indent, PHP 8.2+ features), Laravel Pint, PHPStan / Psalm.

## Naming and structure

| Construct | Convention | Example |
| :--- | :--- | :--- |
| Namespaces, classes, enums, traits | `PascalCase` | `App\Services\InvoiceService` |
| Methods, functions, variables | `camelCase` | `findForTenant`, `$tenantId` |
| Class constants | `UPPER_SNAKE_CASE` | `MAX_ATTEMPTS` |
| Database columns and Blade views | `snake_case` / `kebab-case` | `tenant_id`, `invoices/show.blade.php` |

## Idiomatic syntax rules

- Start every PHP file with `declare(strict_types=1);` right after `<?php`.
- Declare explicit parameter types, property types, and return types on all methods and functions.
- Always use strict comparison (`===`, `!==`) instead of loose equality (`==`, `!=`) to prevent type-juggling bugs.
- Prefer `readonly` classes or constructor property promotion (`public function __construct(private readonly InvoiceRepository $invoices)`).
- Use `match` expressions instead of fall-through `switch` blocks when returning values.
- In Laravel, validate inputs via dedicated `FormRequest` classes and pass `$request->validated()` rather than `$request->all()`.
- Keep controllers thin; move authorization to Policies (`$this->authorize('view', $invoice)`) and complex domain logic to services or actions.

## Security-first syntax

- Always escape output in Blade with `{{ $value }}`; avoid `{!! $value !!}` unless sanitized HTML is explicitly required.
- Use Eloquent bindings or parameterized `DB::select('... WHERE id = ?', [$id])`; never interpolate variables into `DB::raw()` or `whereRaw()`.
- Define explicit `$fillable` allowlists on Eloquent models; never set `$guarded = []` on user-mutable models.
- Never call `unserialize()` on untrusted input, and use `hash_equals()` and `random_bytes()` for tokens and MACs.

## Preferred example

```php
<?php

declare(strict_types=1);

namespace App\Http\Controllers;

use App\Http\Requests\UpdateProfileRequest;
use App\Models\Invoice;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;

final class InvoiceController extends Controller
{
    public function show(Request $request, Invoice $invoice): JsonResponse
    {
        if ($invoice->tenant_id !== $request->user()->tenant_id) {
            abort(404);
        }

        return response()->json([
            'id' => $invoice->id,
            'total_cents' => $invoice->total_cents,
        ]);
    }

    public function updateProfile(UpdateProfileRequest $request): JsonResponse
    {
        $user = $request->user();
        $user->update($request->validated());

        return response()->json(['id' => $user->id]);
    }
}
```

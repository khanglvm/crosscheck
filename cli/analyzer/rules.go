package analyzer

import "strings"

// AllRules returns the complete catalog of CrossCheck's 8 Gno v1.8.1-rc.1 AST rules.
func AllRules() []RuleSpec {
	return []RuleSpec{
		{
			ID:        "CC-001",
			Name:      "Missing cur realm crossing guard",
			Severity:  SeverityCritical,
			Category:  "crossing-safety",
			Summary:   "Exported state-mutating realm function lacks a `cur realm` first parameter or calls an external realm without `cross(cur)`.",
			Rationale: "In Gno v1.8.1-rc.1, crossing functions must explicitly declare `cur realm` as the first parameter so realm boundaries and `cur.Previous()` caller identity are enforced by the VM. Calling an external realm without `cross(cur)` breaks crossing semantics.",
			Remediation: "Add `cur realm` as the first parameter on exported mutating realm entrypoints and pass `cross(cur)` when invoking external crossing functions.",
			ExampleFix: "func Submit(cur realm, id string) {\n    caller := cur.Previous().Address()\n    ...\n}",
		},
		{
			ID:        "CC-002",
			Name:      "Confused-deputy authorization via OriginCaller",
			Severity:  SeverityCritical,
			Category:  "authorization",
			Summary:   "Authorization relies on `OriginCaller()` without a direct-call guard, exposing the realm to malicious intermediary realm phishing.",
			Rationale: "When a user interacts with a malicious realm that forwards a call to your realm, `OriginCaller()` still returns the victim's EOA address. Use `cur.Previous().Address()` (or `runtime.PreviousRealm().Address()`), and require `cur.Previous().IsUserCall()` or `runtime.AssertOriginCall()` only when direct EOA calls are mandatory.",
			Remediation: "Replace `OriginCaller()` with `cur.Previous().Address()` for access control, or enforce `if !cur.Previous().IsUserCall() { panic(...) }` before reading origin state.",
			ExampleFix: "caller := cur.Previous().Address()\nif caller != owner {\n    panic(\"unauthorized\")\n}",
		},
		{
			ID:        "CC-003",
			Name:      "Unbounded avl.Tree or slice iteration",
			Severity:  SeverityHigh,
			Category:  "denial-of-service",
			Summary:   "`avl.Tree.Iterate`/`ReverseIterate` or package-level collection loop runs without a page limit or early break.",
			Rationale: "Unbounded iterations over on-chain trees or slices grow linearly with state size until `Render` or mutating transactions exceed gas limits and brick the realm.",
			Remediation: "Use `IterateByOffset(offset, limit, ...)` or stop iteration once a bounded `pageSize` counter is reached (`return count >= pageSize`).",
			ExampleFix: "rows := 0\ntree.ReverseIterate(\"\", \"\", func(k string, v any) bool {\n    rows++\n    return rows >= pageSize\n})",
		},
		{
			ID:        "CC-004",
			Name:      "Unchecked coin transfer or attachment",
			Severity:  SeverityHigh,
			Category:  "asset-safety",
			Summary:   "`banker.SendCoins` or `OriginSend()` is used without exact denomination, positive-amount, or direct-call validation.",
			Rationale: "Accepting unvalidated `OriginSend()` envelopes allows multi-denom smuggling, zero-value mints, or intermediary realm envelope reuse. Calling `SendCoins` without positive-amount guards can panic or drain balances.",
			Remediation: "Verify `cur.Previous().IsUserCall()`, enforce `len(sent) == 1 && sent.AmountOf(\"ugnot\") == expected`, and check `amount > 0` before calling `SendCoins`.",
			ExampleFix: "if !cur.Previous().IsUserCall() {\n    panic(\"direct call required\")\n}\nsent := unsafe.OriginSend()\nif len(sent) != 1 || sent.AmountOf(\"ugnot\") != total || total <= 0 {\n    panic(\"invalid deposit\")\n}",
		},
		{
			ID:        "CC-005",
			Name:      "Unsafe init() side effects",
			Severity:  SeverityHigh,
			Category:  "determinism",
			Summary:   "`init()` depends on `time.Now()`, `ChainHeight()`, banker/caller context, or unguarded state mutations.",
			Rationale: "Code in `init()` runs during package publication and genesis replay. Relying on block timestamps, block heights, caller identity, or coin transfers in `init()` creates fragile deployment assumptions and non-reproducible test behavior.",
			Remediation: "Keep `init()` pure or move initialization into an explicit admin-guarded crossing function.",
			ExampleFix: "func Bootstrap(cur realm, admin address) {\n    if initialized {\n        panic(\"already initialized\")\n    }\n    ...\n}",
		},
		{
			ID:        "CC-006",
			Name:      "Unbounded storage-deposit liability",
			Severity:  SeverityMedium,
			Category:  "storage-economics",
			Summary:   "User-controlled string or slice input is stored on-chain without a length cap under the Onyx 100 ugnot/byte storage deposit rule.",
			Rationale: "On Onyx, every stored byte requires a 100 ugnot storage deposit. Accepting unbounded strings or slices into persistent `avl.Tree` or slice storage lets callers inflate storage deposit costs or exhaust transaction deposit caps.",
			Remediation: "Enforce explicit maximum lengths on user-supplied strings and slices before writing to persistent realm storage.",
			ExampleFix: "if len(summary) > 280 {\n    panic(\"summary exceeds 280 bytes\")\n}",
		},
		{
			ID:        "CC-007",
			Name:      "Unchecked integer overflow or division in coin arithmetic",
			Severity:  SeverityMedium,
			Category:  "arithmetic",
			Summary:   "Coin or amount `int64` arithmetic performs multiplication, addition, or division without overflow, negative, or zero-divisor guards.",
			Rationale: "Gno uses two's-complement `int64` arithmetic that wraps silently on overflow and panics on division by zero, which can corrupt escrow accounting or lock funds.",
			Remediation: "Reject negative amounts, guard against `maxInt64` overflow before adding or multiplying, and check divisors for `<= 0` before dividing.",
			ExampleFix: "if amount <= 0 || total > maxInt64-amount {\n    panic(\"amount overflow\")\n}\ntotal += amount",
		},
		{
			ID:        "CC-008",
			Name:      "Missing Render or unescaped Markdown interpolation",
			Severity:  SeverityLow,
			Category:  "gnoweb-security",
			Summary:   "Realm omits `Render(path string) string` or interpolates unsanitized user fields directly into gnoweb Markdown output.",
			Rationale: "Interpolating raw user strings into Markdown tables, links, or `<gno-*>` markup allows phishing links, broken tables, or gnoweb tag injection.",
			Remediation: "Expose `Render(path string) string` on realms and pass every user-supplied string through `sanitize.InlineText`, `sanitize.TableCell`, or `sanitize.URL`.",
			ExampleFix: "b.WriteString(\"| \" + sanitize.TableCell(report.Summary) + \" |\")",
		},
	}
}

// FindRule looks up a rule by ID (case-insensitive, e.g. "CC-001" or "cc-001").
func FindRule(id string) (RuleSpec, bool) {
	norm := strings.ToUpper(strings.TrimSpace(id))
	for _, r := range AllRules() {
		if r.ID == norm {
			return r, true
		}
	}
	return RuleSpec{}, false
}

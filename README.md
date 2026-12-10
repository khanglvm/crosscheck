# CrossCheck

CrossCheck is a static security analyzer, MCP tool server, and on-chain audit attestation registry for Gno.land (`v1.8.1-rc.1`) smart contracts. It helps realm authors, auditors, and CI pipelines catch Gno-specific vulnerability classes before deployment and publish verifiable SHA-256 audit digests on-chain.

- Live browser inspector: https://khanglvm.github.io/crosscheck/
- 60-second studio demo walkthrough (MP4): https://khanglvm.github.io/crosscheck/demo-walkthrough.mp4
- 60-second demo film (YouTube): https://youtu.be/qEhOJT5mhnI
- Pure package on Onyx: https://onyx.testnets.gno.land/p/nym-khanglvm001/auditcheck/v0 (`gno.land/p/nym-khanglvm001/auditcheck/v0`)
- Attestation realm on Onyx: https://onyx.testnets.gno.land/r/nym-khanglvm001/crosscheck (`gno.land/r/nym-khanglvm001/crosscheck`)
- Chain: `onyx-1` (Gno `v1.8.1-rc.1`, namespace `nym-khanglvm001`, deployer `g1d74q3dqmwysvyev0qdu9flf8gtwl06ylyvyg9w`)

## Live deployment on Onyx

Both the pure package and the attestation realm are live on `onyx-1`, along with two active Grade A attestations (`0/0/0/0` findings):

| Step | Height | Transaction hash |
|---|---:|---|
| Register `nym-khanglvm001` | 1751425 | `cD53VPd/CI/PNPVgPlTCM3yC1vU+TNPzZfEuhfjkrzU=` |
| Deploy `gno.land/p/nym-khanglvm001/auditcheck/v0` | 1751466 | `BGlOcIw5sErjQVlhWJdCa/xzITWjlgTBDOcNNopwqF0=` |
| Deploy `gno.land/r/nym-khanglvm001/crosscheck` | 1751478 | `1t1MH5R9IbKrdfJGpF3EnFuWBbFoZ9jBW06380JuVT4=` |
| Attestation #1: `gno.land/r/nym-khanglvm001/crosscheck` (Grade A, `6d3c22a2b879`) | 1751487 | `9lNzVRpCLNilr4PivI8yE4PPJJO+j96UZgEM+ZAuA9U=` |
| Attestation #2: `gno.land/r/nym-khanglvm001/milestonevault` (Grade A, `50f7f12982f1`) | 1751492 | `8G0b6iOZQagai7Ky4Yj1yW1eawEyMH2QyqxO6RLmAz0=` |

Both realms appear on the live leaderboard at https://onyx.testnets.gno.land/r/nym-khanglvm001/crosscheck (`vm/qrender` verified, HTTP 200).

## Quick start

Prerequisites: Go 1.23+ for the CLI and MCP server; Gno `v1.8.1-rc.1` (`gno`, `gnokey`, `gnodev`) for contract tests and local chain execution.

1. Run the analyzer on the repository's own Gno packages:

```sh
cd cli
go run . scan ../gno --fail-on medium
```

Expected output:

```text
CrossCheck v0.1.0 | Grade: A
Target:       ../gno (4 files)
Module:       gno.land/r/nym-khanglvm001/crosscheck
Source Hash:  5e77712a72593f0c2a769f76106d4dd6a5add42c42c585c277a491f8410a7277
Report Hash:  6d3c22a2b879448e33d5d9eb3fc3930159df80300cab1952bd99238aa948ce6c
Findings:     0 Critical | 0 High | 0 Medium | 0 Low | 0 Info
Onyx Storage: 31193 bytes -> 3119300 ugnot (3.1193 GNOT) deploy deposit | ~722 B/entry (72200 ugnot/entry)

No findings reported.
```

2. Export SARIF 2.1.0 for GitHub Code Scanning or fail CI on high severity issues:

```sh
go run . scan ./testdata/vulnerable --format sarif > crosscheck.sarif
go run . scan ./testdata/vulnerable --fail-on high
```

3. Generate an exact `gnokey` call to publish an on-chain attestation:

```sh
go run . attest-cmd ../gno --pkg-path gno.land/r/nym-khanglvm001/crosscheck
```

## Security rules

The analyzer parses `.gno` files with Go's standard `go/parser` and `go/ast` packages (zero third-party dependencies) and checks eight Gno `v1.8.1-rc.1` vulnerability classes.

| Rule | Severity | What it checks | Recommended fix |
|---|---|---|---|
| `CC-001` | CRITICAL | Exported mutating realm function lacks `cur realm` as its first parameter, or external `gno.land/r/...` call omits `cross(cur)`. | Declare `func Fn(cur realm, ...)` and pass `cross(cur)` on external realm calls. |
| `CC-002` | CRITICAL | `OriginCaller()` used for authorization without a direct-call guard, exposing the realm to intermediary realm phishing. | Authenticate with `cur.Previous().Address()`, or guard with `cur.Previous().IsUserCall()`. |
| `CC-003` | HIGH | `avl.Tree.Iterate`/`ReverseIterate` never returns `true`, or a package-level slice/map loop runs without pagination. | Stop when `rows >= pageSize` or use `IterateByOffset(offset, limit, ...)`. |
| `CC-004` | HIGH | `banker.SendCoins` lacks positive-amount validation, or `OriginSend()` lacks direct-call and exact denom/length checks. | Verify `cur.Previous().IsUserCall()`, `len(sent) == 1`, exact `ugnot` amount, and `amount > 0`. |
| `CC-005` | HIGH | `init()` reads `time.Now()`, chain height, banker/origin state, or mutates persistent trees without an idempotency guard. | Keep `init()` pure and run stateful setup in an explicit crossing function. |
| `CC-006` | MEDIUM | Unbounded user strings or slices persisted on-chain under the Onyx `100 ugnot/byte` storage deposit rule. | Check `len(input) <= maxLen` before persisting to `avl.Tree`, maps, or slices. |
| `CC-007` | MEDIUM | Coin `int64` multiplication or addition without overflow/negative guards, or division by an unguarded divisor. | Reject non-positive amounts, guard against `maxInt64` overflow, and check `divisor > 0`. |
| `CC-008` | LOW | Realm omits `Render(path string) string` or interpolates raw user fields into gnoweb Markdown tables or links. | Implement `Render` and escape user strings with `sanitize.TableCell` or `sanitize.InlineText`. |

Grading rubric (shared across the Go CLI, `auditcheck/v0` pure package, and web inspector):

- `A`: 0 Critical, 0 High, 0 Medium
- `B`: 0 Critical, 0 High, 1 or more Medium
- `C`: 0 Critical, 1 High
- `D`: 0 Critical, 2 or more High
- `F`: 1 or more Critical

## MCP server for coding agents

`crosscheck mcp` runs a JSON-RPC 2.0 stdio server exposing three tools so agents in Claude, Antigravity, or Codex can audit Gno contracts directly:

- `scan_gno_path`: Scans a local `.gno` file, directory, or raw source string and returns structured JSON findings, SHA-256 digests, and grade.
- `estimate_storage_deposit`: Calculates Onyx deploy storage deposit (`100 ugnot/byte`) and estimated per-entry AVL growth cost.
- `explain_rule`: Returns rationale, remediation, and a Gno `v1.8.1-rc.1` fix example for `CC-001` through `CC-008`.

Example MCP server entry:

```json
{
  "mcpServers": {
    "crosscheck": {
      "command": "/path/to/crosscheck",
      "args": ["mcp"]
    }
  }
}
```

Build the standalone binary from `cli/`:

```sh
cd cli
go build -o crosscheck .
```

## On-chain architecture

`gno/p/auditcheck/v0` (`gno.land/p/nym-khanglvm001/auditcheck/v0`) is a pure package with no `chain/runtime` or `chain/banker` imports. Any realm can import it for `Report`, `SeverityCounts`, `Grade`, 64-character lowercase SHA-256 digest validation, pagination windows (`ParsePageQuery`), and gnoweb Markdown table escaping.

`gno/r/crosscheck` (`gno.land/r/nym-khanglvm001/crosscheck`) is the on-chain attestation registry built with Gno `v1.8.1-rc.1` crossing syntax:

- `SubmitAttestation(cur realm, pkgPath, sourceHash, reportHash, toolVersion string, critical, high, medium, low int, storageBytes int64, summary string) int`
- `EndorseAttestation(cur realm, id int)` (peer auditor co-signing; blocks self-endorsement and duplicates)
- `RevokeAttestation(cur realm, id int, reason string)` (original auditor only; falls back `GetLatestReport` to the prior active report within a bounded scan)
- `GetReport(id int)`, `GetLatestReport(pkgPath string)`, `AttestationCount()`, `Stats()`
- `Render(path string) string` serving `/` (paginated leaderboard and recent attestations), `/realm/<pkgPath>`, `/auditor/<g1addr>`, `/report/<id>`, `/guide`, `/json`, and `/json/realm/<pkgPath>`

Every tree traversal in `crosscheck` is strictly bounded (`IterateByOffset` or early exit at `pageSize`), and every user string is length-capped and escaped with `sanitize.TableCell` / `sanitize.InlineText`.

## Verification results

All checks were executed locally against Gno `v1.8.1-rc.1` and Go `1.27.3`:

- `go test -v ./...` (`cli/`): 18/18 tests passed across `cli`, `cli/analyzer`, and `cli/mcp` (including all 8 individual rules, vulnerable and hardened fixtures, SARIF 2.1.0 validation, deterministic digests, CLI exit codes, and full MCP stdio JSON-RPC round-trips).
- `gno test -v ./...` (`gno/`): 22/22 tests passed (10 in `p/auditcheck/v0`, 12 in `r/crosscheck`), covering grading, input bounds, invariant checks, `cur.Previous().Address()` realm calls, coin rejection, revocation fallback, pagination, Markdown escaping, and JSON render snapshots.
- Self-dogfood scan (`crosscheck scan ./gno --fail-on low`): Grade A, `0 Critical | 0 High | 0 Medium | 0 Low | 0 Info`.
- Local `gnodev` E2E test: Loaded both package and realm on local `gnodev`, executed `SubmitAttestation` (gas used `11,115,646`, storage delta `7,926 bytes`, storage fee `792,600 ugnot`) and `EndorseAttestation` (gas used `7,696,119`, storage delta `436 bytes`, storage fee `43,600 ugnot`), and verified `vm/qrender` Markdown and JSON output.
- Real-world codebase validation: Running `crosscheck scan` on MilestoneVault's `gno/` codebase caught a genuine unbounded `ReverseIterate` loop in `renderUser` (`CC-003`, High) and unchecked coin sums (`CC-007`). Bounding `renderUser` pagination and guarding coin sums brought MilestoneVault to Grade A (`0 Critical | 0 High | 0 Medium | 0 Low`) with 29/29 passing `gno test` checks.
- Web inspector (`docs/index.html`): 0 console errors and `CLS = 0.0000` at both `1440x900` and `390x844` in headless Chromium.

Watch the [60-second demo film on YouTube](https://youtu.be/qEhOJT5mhnI) or the [60-second demo walkthrough](https://khanglvm.github.io/crosscheck/demo-walkthrough.mp4) (thumbnail in [marketing/crosscheck_demo_thumb.png](marketing/crosscheck_demo_thumb.png)), or follow [docs/DEMO.md](docs/DEMO.md) to run each step locally.

## Repository layout

```text
cli/               Zero-dependency Go AST analyzer, SARIF exporter, and MCP server
cli/testdata/      Vulnerable (triggers all 8 rules) and hardened (Grade A) fixtures
gno/p/auditcheck/  Pure Gno package gno.land/p/nym-khanglvm001/auditcheck/v0
gno/r/crosscheck/  On-chain attestation realm gno.land/r/nym-khanglvm001/crosscheck
docs/index.html    Static browser inspector and live vm/qrender viewer (GitHub Pages)
docs/DEMO.md       Step-by-step demo script
scripts/           Turnkey Onyx deployment (deploy-onyx.sh) and local gnodev (dev.sh)
```

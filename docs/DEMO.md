# CrossCheck demo script

Follow these steps to demonstrate the static analyzer, MCP server, local on-chain attestation registry, and static web inspector.

## 1. Scan a vulnerable realm and a hardened realm

```sh
cd cli
go run . scan ./testdata/vulnerable --format text
```

The vulnerable fixture triggers all eight rules (`CC-001` through `CC-008`) and receives Grade F, along with exact file/line locations, remediation hints, and Onyx deploy deposit math.

Now scan CrossCheck's own Gno codebase:

```sh
go run . scan ../gno --fail-on low
```

Result: Grade A (`0 Critical | 0 High | 0 Medium | 0 Low | 0 Info`), exit code `0`, and deterministic SHA-256 source and report hashes.

## 2. Export SARIF 2.1.0 for GitHub Code Scanning

```sh
go run . scan ./testdata/vulnerable --format sarif | head -n 40
```

## 3. Exercise the MCP stdio server

Send an `initialize`, `tools/list`, and `tools/call` sequence directly to `crosscheck mcp`:

```sh
printf '%s\n%s\n%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"demo","version":"1.0"}}}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' \
  '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"explain_rule","arguments":{"rule_id":"CC-002"}}}' \
  | go run . mcp
```

## 4. Run Gno contract tests and local gnodev E2E

```sh
cd ../gno
gno test -v ./...
```

Start a local `gnodev` node in another terminal:

```sh
./scripts/dev.sh
```

Generate the exact attestation transaction from the CLI:

```sh
cd cli
go run . attest-cmd ../gno \
  --pkg-path gno.land/r/nym-khanglvm001/crosscheck \
  --chainid dev \
  --remote 127.0.0.1:26657 \
  --key auditor1
```

Broadcast the printed `gnokey maketx call` command, then endorse report `#1` from a second auditor key (`EndorseAttestation -args 1`) and inspect the live gnoweb page at `http://127.0.0.1:8888/r/nym-khanglvm001/crosscheck`.

## 5. Open the browser inspector

Open https://khanglvm.github.io/crosscheck/ (or `docs/index.html` locally):

1. Switch between `Vulnerable Vault`, `Hardened MilestoneVault`, and `CrossCheck Registry` to compare Grade F vs Grade A scans and live Onyx storage deposit projections.
2. Adjust the projected tree entry count to model `100 ugnot/byte` storage growth.
3. Select `Local gnodev (127.0.0.1:26657)` or `Onyx testnet (onyx-1)` under On-chain attestation registry and click `Query vm/qrender`.

## 6. Deploy to Onyx testnet once funded

Fund `g1d74q3dqmwysvyev0qdu9flf8gtwl06ylyvyg9w` with at least 12 GNOT from https://faucet.gno.land, then run:

```sh
./scripts/deploy-onyx.sh
```

# Project metrics

CI produces current code-scale reports, multi-stack coverage summaries, and SVG charts on every push and pull request. Each run appends a summary table to the GitHub Actions Job Summary; pushes to `main` also upload `project-metrics-*` artifacts (30-day retention) containing a proposed updated `metrics/history.json`, refreshed SVGs, `dependency-inventory.md`, and raw LCOV / Go coverprofile reports.

Following [`masanork/mikaki`](https://github.com/masanork/mikaki), the CI metrics job runs with read-only repository permissions (`contents: read`, `actions: read`) to preserve OpenSSF Scorecard `Token-Permissions` compliance and never pushes directly to `main`. Publish refreshed history and charts through a reviewed PR (or via [`scripts/publish-metrics.sh`](../scripts/publish-metrics.sh) when publishing from an authorized branch). History in a new proposal starts from the checked-in `metrics/history.json`, so unpublished earlier points should be reconciled if multiple runs are batched.

![Stacked source size: first-party implementation by language and tests](code-size.svg)

![Multi-stack test coverage over time](coverage.svg)

See the [direct dependency inventory](dependency-inventory.md) for direct manifest package names and resolved runtime dependency source lines, and [`docs/security/cbom.cdx.json`](../docs/security/cbom.cdx.json) / `npm run bom:generate` for the full CycloneDX 1.6 SBOM and CBOM.

The size chart tracks only first-party code maintained in this repository. Runtime dependency source is measured in the inventory but omitted from the chart so transitive package trees do not obscure first-party trends.

## Measurement scope

- **Code size** counts physical lines in tracked first-party source files across:
  - Rust (`crates/`, excluding `crates/vendor/`)
  - TypeScript / JavaScript (`protocol/` excluding `protocol/vendor/`, `worker/`, `mcp/`, `deploy/`, `site/`, `scripts/`, `test/`)
  - Go (`interop/go/`)
  - Kotlin / Swift (`sdk/android/`, `sdk/ios/`, excluding generated UniFFI bindings `send_crypto_ffi.*` and `Package.swift`)
  - Lean 4 formal specifications (`docs/formal/delivery/`)
- **Tests** are counted separately from implementation: dedicated test directories/files (`test/`, `tests/`, `Tests/`, `*_test.go`, `*.test.*`, `*Test.kt`, `*Tests.swift`) plus inline Rust `#[cfg(test)]` modules identified with a brace-counting heuristic. Use the chart as a consistent trend rather than an exact semantic LOC count.
- **Coverage** tracks the three core stacks exercised by `.github/workflows/check.yml`:
  - **Rust** (`cargo llvm-cov --workspace --locked`): line, region, and function coverage across all workspace crates (enforcing `--fail-under-lines 75`).
  - **TypeScript / Node.js** (`npm run test:coverage` via Node 22 `--experimental-test-coverage` LCOV): line, branch, and function coverage of loaded first-party JS/TS modules (`protocol/`, `worker/`, `mcp/`, `deploy/`, `scripts/`), excluding `test/**` and `protocol/vendor/**`. Platform-specific entrypoints not imported in Node unit tests (`worker/index.ts`, `deploy/firebase/index.ts`) are not loaded by this runner.
  - **Go** (`go test -race -coverprofile=... ./...` in `interop/go/`): statement coverage across `interop/go/...`, including cross-language Go/TS/Rust E2E tests.
  - Android Kotlin (`sdk/android/`) and iOS Swift (`sdk/ios/`) unit tests run in separate platform workflows (`android-app.yml`, `ios-sdk.yml`) and are not plotted on this chart yet.
- **History** records one snapshot per UTC calendar day (`YYYY-MM-DD`), keeping the latest measured commit for that day and plotting up to the latest 90 days.

## Reproducing locally

```sh
# 1. TypeScript / Node.js coverage (LCOV)
npm run test:coverage

# 2. Rust coverage (requires llvm-tools-preview + cargo-llvm-cov)
mkdir -p artifacts
cargo llvm-cov --workspace --locked --no-report
cargo llvm-cov report --locked --json --summary-only --output-path artifacts/rust-coverage.json

# 3. Go coverage (requires compiled TS + Rust binaries for full tri-lang E2E)
cargo build --locked -p send-relay-bin -p send-client
(cd interop/go && go test -count=1 -coverprofile=../../artifacts/go-coverage.out ./...)

# 4. Generate charts and update metrics/
npm run metrics:record
```

# oxgate

**Server-free, single-binary Rust Quality Gate & dependency analyzer built on [Oxc](https://oxc.rs) — a 100× faster drop-in replacement for SonarQube and Knip.**

Zero JVM. Zero Postgres. Zero Node.js runtime. One ~4.4 MB static Rust binary that scans **350+ monorepo packages in under a second**, reads your existing `sonar-project.properties`, evaluates exact PR **new-code Quality Gates**, catches **unused/unlisted dependencies, unused files, and unused exports**, and outputs terminal diagnostics, sticky GitHub PR comments, inline annotations, JSON, and SARIF 2.1.0.

```mermaid
flowchart LR
  In["Monorepo + git diff + lcov.info + optional SARIF"] --> Core["oxgate-core\nWorkspaces, oxgate.toml & sonar-project.properties"]
  Core --> Check["oxgate check (Parallel Rayon + Oxc)"]
  Core --> Deps["oxgate deps (Parallel Rayon + Oxc)"]
  Check --> JS["oxgate-js\nExact S3776 + Sonar-way rules"]
  Check --> CPD["oxgate-cpd\nToken-normalized Rabin-Karp"]
  Check --> COV["oxgate-coverage\nLCOV / Istanbul diff-coverage"]
  Check --> SEC["oxgate-secrets\nRegexSet + Shannon entropy"]
  JS & CPD & COV & SEC --> Gate["New-Code Quality Gate\nPR Comment • Annotations • SARIF • JSON"]
  Deps --> Graph["Module & Export Graph\nJS/TS • Svelte • Vue • Wrangler • Scripts"]
  Graph --> DepsOut["Unused/Unlisted Deps • Dead Files • Dead Exports"]
```

## Features

### `oxgate check` — Server-Free SonarQube Replacement
- **Drop-in SonarQube compatibility:** Automatically reads `sonar-project.properties` (`sonar.sources`, `sonar.exclusions`, `sonar.coverage.exclusions`, `sonar.cpd.exclusions`, `sonar.javascript.lcov.reportPaths`) and legacy `// NOSONAR` comments. Works cleanly on packages without `sonar-project.properties` too (matching by workspace `package.json` name or directory name).
- **Exact PR New-Code Quality Gates:** Intersects violations, security hotspots, line & branch coverage, and copy-paste duplication with `git diff <base>...HEAD` (with automatic `<base>..HEAD` fallback for shallow CI clones).
- **Sonar-way defaults:** Enforces `0` new violations, `0` new security hotspots, `0` secrets, `>= 80%` new-code coverage (when `>= 20` new coverable lines), and `<= 3%` new-code duplication density (when `>= 20` new lines). Without `--base` (e.g., pushes to `main`), legacy debt is never failed — only secrets (and any explicitly configured `max_total_*` / `min_total_*` ceilings) are enforced.
- **Oxc-powered JS/TS engine:** Exact SonarQube **Cognitive Complexity (`S3776`)** matching the Sonar whitepaper, plus curated Sonar-way bug, smell, and security-hotspot rules (`S6671`, `S1066`, `S4326`, `S2871`, `S6325`, `S6582`, `S1871`, `S1751`, `S1481`, `S1763`, `S1523`, `S4790`, `S5852`, `S5332`, `S5148`).
- **Unified SARIF 2.1.0 ingestion:** Fold `oxlint --format sarif`, `semgrep`, `clippy`, or `ruff` directly into the same New-Code Quality Gate (`--import-sarif` or `--run-oxlint`).
- **Git-tracked suppressions:** `// oxgate-ignore S3776 -- rationale`, `// oxgate-ignore-next-line`, `// oxgate-ignore-file` — reviewed in Git instead of clicked in a stateful database UI.

### `oxgate deps` — High-Speed Rust Knip Replacement
- **Full monorepo dependency & dead-code graph:** Discovers root + npm/yarn/pnpm workspaces (`package.json` `workspaces` and `pnpm-workspace.yaml`) and parses every JS/TS/JSX/TSX/MJS/CJS/Svelte/Vue file in parallel with Oxc.
- **Multi-`<script>` SFC support:** Extracts and parses *all* `<script>` blocks (including `<script module>` + instance `<script>`) in `.svelte` and `.vue` files, distinguishing module exports from component props.
- **Zero-config smart entry discovery:** Automatically recognizes `package.json` (`main`, `module`, `bin`, `exports`, `scripts`, `lint-staged`), Cloudflare `wrangler.toml`/`.json`/`.jsonc` (`main`), SvelteKit routes/hooks/params (`$lib`, `$app`, `$env`, `$types`), Vitest/Vite/ESLint/Playwright/Storybook configs, `tsconfig.json` `paths`, and `.github/workflows/*.yml` scripts.
- **Instant pre-commit / scoped checks:** Filter to one or more workspaces via `-W` / `--workspace <path-or-name>` to run in ~30 ms on staged packages.
- **Built-in runtime awareness:** Recognizes Node.js built-ins (`node:*` and bare built-ins), `cloudflare:*`, `bun:*`, Vite `virtual:*` and `import.meta.glob(...)`, `vi.mock()` / `vi.importActual()`, `require()`, and dynamic `import()`.

## Benchmarks (Real-World Monorepos)

Measured on Apple Silicon (`oxgate v0.1.0`, ~4.4 MB static release binary):

### `oxgate check` vs SonarQube

| Workload | Files | Lines of Code | SonarQube 25.1 | `oxgate check` | Speedup |
| --- | ---: | ---: | ---: | ---: | ---: |
| 28-package service monorepo | 1,152 | 213,825 | ~8–12 job-min | **~250 ms** | **~1,900×+** |
| 17-package app monorepo | 2,679 | 540,175 | ~6–10 job-min | **~350–750 ms** | **~600×+** |
| 351-package monorepo (full + PR diff) | 4,900 | 632,174 | ~35 lane-min (4m26s across 8 lanes) | **~0.95–1.5 s** | **~200× wall / ~1,500× compute** |

### `oxgate deps` vs Knip

| Workload | Active Workspaces | Source Files | Knip | `oxgate deps` | Speedup |
| --- | ---: | ---: | ---: | ---: | ---: |
| Single workspace (`-W packages/foo`) | 1 | 19 | ~3–6 s | **34 ms** | **~100×+** |
| 28-package service monorepo | 28 | 2,492 | ~15–25 s | **155 ms** | **~100×+** |
| 17-package SvelteKit + Workers monorepo | 17 | 5,509 | ~20–35 s | **329 ms** | **~80×+** |
| 352-package monorepo (267 active) | 267 | 6,941 | ~60–90 s | **544 ms** | **~120×+** |

## Installation

### Download Prebuilt Release Binary

Prebuilt binaries are published on [GitHub Releases](https://github.com/goyalu/oxgate/releases) for:
- `x86_64-unknown-linux-musl` (static Linux x86_64)
- `aarch64-unknown-linux-musl` (static Linux ARM64)
- `aarch64-apple-darwin` (Apple Silicon macOS)

```bash
VERSION=v0.1.2
TARGET=x86_64-unknown-linux-musl   # or aarch64-unknown-linux-musl / aarch64-apple-darwin
curl -fsSLO "https://github.com/goyalu/oxgate/releases/download/${VERSION}/oxgate-${VERSION}-${TARGET}.tar.gz"
curl -fsSLO "https://github.com/goyalu/oxgate/releases/download/${VERSION}/SHA256SUMS.txt"
grep "oxgate-${VERSION}-${TARGET}.tar.gz" SHA256SUMS.txt | sha256sum -c -
tar -xzf "oxgate-${VERSION}-${TARGET}.tar.gz"
sudo mv oxgate /usr/local/bin/
```

### Build from Source

Requires Rust 1.97+:

```bash
cargo install --git https://github.com/goyalu/oxgate oxgate-cli
```

## Quick Start

```bash
# 1. Quality Gate check against origin/main
oxgate check . --base origin/main

# 2. Instant pre-commit check on staged git index blobs (auto-scoped, ignores unstaged edits)
oxgate check . --staged

# 3. Scope check to specific packages (works with or without sonar-project.properties)
oxgate check . --base origin/main -p pkg-a -p @scope/pkg-b --json-out report.json

# 3. Fold oxlint's rules into the same New-Code Quality Gate
oxgate check . --base origin/main --run-oxlint \
  --markdown-out oxgate-comment.md \
  --sarif-out oxgate.sarif

# 4. Dependency & dead-code analysis (Knip replacement)
oxgate deps .

# 5. Fast pre-commit check scoped to staged workspaces
oxgate deps . -W packages/api-service -W packages/web

# 6. Generate a starter oxgate.toml or migrate sonar-project.properties
oxgate init
oxgate migrate-sonar . --write oxgate.toml

# 7. List all native rules and SonarQube rule ID mappings
oxgate rules
```

## Configuration (`oxgate.toml`)

```toml
sonar_compat = true
compat_nosonar = true

[gate]
max_new_violations = 0
max_new_security_hotspots = 0
max_secrets = 0
min_new_coverage = 80.0
max_new_duplication = 3.0
min_new_lines_for_coverage = 20
min_new_lines_for_duplication = 20

[rules]
max_cognitive_complexity = 15

[cpd]
enabled = true
min_tokens = 100
min_lines = 10
normalize_identifiers = true

[secrets]
enabled = true
skip_test_fixtures = true

[deps]
enabled = true
check_unused_deps = true
check_unlisted_deps = true
check_unused_files = true
check_unused_exports = true
ignore_workspaces = ["packages/legacy-pkg"]
ignore_files = ["archives/**", "tools/**"]
ignore_dependencies = ["wrangler"]
ignore_binaries = ["check-outdated"]
ignore_unresolved = ['\$app/.*', '\$env/.*', '\$types']
entry = ["scripts/*.mjs"]

[deps.workspaces."."]
entry = ["tools/*.mjs"]
ignore_dependencies = ["foundation"]

[deps.workspaces."packages/*"]
ignore_unresolved = ['\$lib/generated/.*']

[deps.workspaces."packages/api-service"]
entry = ["scripts/seed.mjs"]
ignore_files = ["src/routes/**"]
ignore_exports_in_files = ["src/providers/*.js"]
```

## Migrating from SonarQube & Knip

### From SonarQube
1. Run `oxgate migrate-sonar . --write oxgate.toml` (or run `oxgate check . --base origin/main` directly — `oxgate` reads `sonar-project.properties` and `// NOSONAR` automatically).
2. Point `--lcov` (or keep `coverage/lcov.info` where `sonar.javascript.lcov.reportPaths` points) to enforce exact new-code line coverage.
3. Replace your SonarQube CI job with `oxgate check` — no server, token, or database required.

### From Knip
Map your `knip.config.js` fields directly into `[deps]` in `oxgate.toml`:

| `knip.config.js` | `oxgate.toml` (`[deps]`) |
| --- | --- |
| `ignoreWorkspaces` | `ignore_workspaces` |
| `ignore` | `ignore_files` |
| `ignoreDependencies` | `ignore_dependencies` |
| `ignoreBinaries` | `ignore_binaries` |
| `ignoreUnresolved` | `ignore_unresolved` |
| `entry` | `entry` |
| `workspaces["packages/foo"]` | `[deps.workspaces."packages/foo"]` |
| `ignoreIssues: { "src/a.js": ["exports"] }` | `ignore_exports_in_files = ["src/a.js"]` |

## GitHub Actions

### Run Quality Gate directly

```yaml
- uses: goyalu/oxgate/action@v0.1.2
  with:
    version: v0.1.2
    base-ref: origin/${{ github.base_ref }}
```

### Install-only mode (for custom `oxgate check` + `oxgate deps` steps)

```yaml
- uses: goyalu/oxgate/action@v0.1.2
  with:
    version: v0.1.2
    install-only: 'true'

- run: oxgate check . --base origin/${{ github.base_ref }} --markdown-out oxgate-comment.md
- run: oxgate deps . --format github-annotations
```

The action downloads the pinned release tarball from GitHub Releases, verifies its SHA-256 checksum against `SHA256SUMS.txt`, caches the binary under `${HOME}/.cache/oxgate/<version>/oxgate`, and adds it to `$GITHUB_PATH`.

## Exit Codes

| Code | Meaning |
| ---: | --- |
| `0` | Passed (or `--no-fail` set) |
| `1` | Quality Gate failed (`oxgate check`) or issues found (`oxgate deps`) |
| `2` | Runtime or configuration error |

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.

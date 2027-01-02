<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/banner-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset=".github/assets/banner-light.svg">
  <img alt="ghas-free-pack: Free security scanning for Shell, Dockerfiles, Terraform HCL and PHP with unified SARIF output." src=".github/assets/banner-dark.svg" width="100%">
</picture>

<p align="center">
  <a href="#quick-start"><picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/btn-1-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset=".github/assets/btn-1-light.svg">
    <img alt="Quick Start" src=".github/assets/btn-1-dark.svg" height="34">
  </picture></a>&nbsp;
  <a href="#pinned-scanners"><picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/btn-2-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset=".github/assets/btn-2-light.svg">
    <img alt="Pinned Scanners" src=".github/assets/btn-2-dark.svg" height="34">
  </picture></a>&nbsp;
  <a href="https://github.com/Booyaka101/ghas-free-pack/releases/tag/v1.6.0"><picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/btn-3-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset=".github/assets/btn-3-light.svg">
    <img alt="Release v1.6.0" src=".github/assets/btn-3-dark.svg" height="34">
  </picture></a>
</p>

<p align="center">
  <a href="https://github.com/Booyaka101/ghas-free-pack/releases/tag/v1.6.0"><img alt="Latest release" src="https://img.shields.io/github/v/release/Booyaka101/ghas-free-pack?style=flat-square&label=release&labelColor=181816&color=c24d2c"></a>
  <a href="https://github.com/Booyaka101/ghas-free-pack/actions/workflows/ci.yml"><img alt="CI status" src="https://img.shields.io/github/actions/workflow/status/Booyaka101/ghas-free-pack/ci.yml?branch=main&style=flat-square&label=ci&labelColor=181816&color=1f6f4a"></a>
  <a href="https://github.com/Booyaka101/ghas-free-pack/actions/workflows/guards.yml"><img alt="Guards status" src="https://img.shields.io/github/actions/workflow/status/Booyaka101/ghas-free-pack/guards.yml?branch=main&style=flat-square&label=guards&labelColor=181816&color=1f6f4a"></a>
  <a href="https://github.com/Booyaka101/ghas-free-pack/pkgs/container/ghas-free-pack"><img alt="Container platforms" src="https://img.shields.io/badge/ghcr-amd64%20%2B%20arm64-5c5a54?style=flat-square&labelColor=181816"></a>
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-5c5a54?style=flat-square&labelColor=181816"></a>
</p>

<p align="center">
  <a href="#quick-start">Quick Start</a>&nbsp;&middot;&nbsp;<a href="#scanners">Scanners</a>&nbsp;&middot;&nbsp;<a href="#pipeline">Pipeline</a>&nbsp;&middot;&nbsp;<a href="#pinned-scanners">Pinned Scanners</a>&nbsp;&middot;&nbsp;<a href="#telemetry">Telemetry</a>&nbsp;&middot;&nbsp;<a href="#reference">Reference</a>
</p>

On **July 14, 2026** GitHub [shipped AI security detections on pull requests](https://github.blog/changelog/2026-07-14-code-scanning-shows-ai-security-detections-on-pull-requests/), but only *"for customers with GitHub Code Security (GitHub Advanced Security)"*. Per [GitHub's own announcement](https://github.blog/security/application-security/github-expands-application-security-coverage-with-ai-powered-detections/), the newly covered ecosystems are **Shell/Bash, Dockerfiles, Terraform configurations (HCL), and PHP**. CodeQL's free tier analyzes none of them.

`ghas-free-pack` covers those same file types with established open-source scanners. No cost, no accounts: one Docker action (`ghcr.io/booyaka101/ghas-free-pack:v1`), one [SARIF 2.1.0](https://json.schemastore.org/sarif-2.1.0.json) report, and one PR comment. `tfsec` was replaced by Trivy in 1.1.0; existing workflows keep working, see [CHANGELOG.md](CHANGELOG.md).

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/demo-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset=".github/assets/demo-light.svg">
  <img alt="ghas-free-pack local verification terminal replay" src=".github/assets/demo-dark.svg" width="100%">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/divider-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset=".github/assets/divider-light.svg">
  <img alt="" src=".github/assets/divider-dark.svg" width="100%">
</picture>

## Quick Start

Add the workflow below to `.github/workflows/security.yml`:

```yaml
# .github/workflows/security.yml
name: Security scan (free)
on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read
  pull-requests: write     # PR summary comment
  security-events: write   # SARIF upload (public repos)

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: Booyaka101/ghas-free-pack@v1
        with:
          github-token: ${{ github.token }}
```

### What you get on every pull request

1. **Inline PR diff annotations** via GitHub Actions workflow commands (`::error` / `::warning`, capped at 10 errors and 10 warnings per step with a truncation notice). Works on private repos without GHAS even when SARIF upload returns HTTP 403.
2. **A PR comment** with a summary table grouped by tool, 🔴/🟠/🔵 severity icons, and links to each rule's documentation. It is edited in place on later pushes, so there is one comment per PR, and notes changed-file scope when `changed-files-only` is enabled.
3. **A job step summary** with the same table. This works on push events too.
4. **A SARIF upload** to GitHub code scanning (`Security -> Code scanning`). Public repos need `security-events: write`. Private repos without GHAS cannot receive the upload, so they get inline annotations, the comment, and the summary.
5. **A meaningful exit code.** The check fails on error-level findings (optionally on warnings too), so branch protection can block a vulnerable PR.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/divider-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset=".github/assets/divider-light.svg">
  <img alt="" src=".github/assets/divider-dark.svg" width="100%">
</picture>

## Scanners

| File type | Scanner | License |
|-----------|---------|---------|
| `*.sh`, `*.bash`, extensionless POSIX/Bash shebang scripts | [ShellCheck](https://github.com/koalaman/shellcheck) | GPL-3.0 |
| `Dockerfile*` | [Hadolint](https://github.com/hadolint/hadolint) | GPL-3.0 |
| `*.tf`, `*.tofu` (OpenTofu) | [Trivy](https://github.com/aquasecurity/trivy) (`trivy config`) | Apache-2.0 |
| `*.php` | [Psalm](https://github.com/vimeo/psalm) (taint analysis) + [PHPStan](https://github.com/phpstan/phpstan) | MIT |

Sample security taint findings flagged at `error` level by Psalm from `test/fixtures/php/vulnerable.php`:

```diff
# test/fixtures/php/vulnerable.php
- echo $_GET['name'];                                                   # TaintedHtml
- mysqli_query($conn, 'SELECT * FROM users WHERE id = ' . $_GET['id']); # TaintedSql
- shell_exec('ls ' . $_GET['dir']);                                     # TaintedShell
```

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/divider-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset=".github/assets/divider-light.svg">
  <img alt="" src=".github/assets/divider-dark.svg" width="100%">
</picture>

## Pipeline

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/pipeline-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset=".github/assets/pipeline-light.svg">
  <img alt="ghas-free-pack 5-stage pipeline: Discover, Scan, Merge SARIF, Report, Gate" src=".github/assets/pipeline-dark.svg" width="100%">
</picture>

The action is a Docker container (`ubuntu:26.04`) with the scanners installed at image build. At run time `entrypoint.sh`:

1. finds the relevant files and runs each enabled scanner with structured output (`/tmp/sc.json`, `/tmp/hd.json`, `/tmp/tv.json`, `/tmp/psalm.sarif`, `/tmp/php.json`);
2. `src/sarif.ts` (compiled into `dist/src/sarif.js`) merges them into one SARIF 2.1.0 file, one run per tool, with `helpUri` rule links and severities mapped to `error`/`warning`/`note` (Trivy CRITICAL and HIGH are errors, MEDIUM is a warning, LOW is a note; Psalm keeps security/taint rules such as `TaintedSql`, `TaintedHtml` and `TaintedShell` at error level). Each result gets the same `primaryLocationLineHash` fingerprint `upload-sarif` would add, so alerts track their code across commits instead of duplicating;
3. `src/comment.ts` (compiled into `dist/src/comment.js`) renders the summary, posts or updates the PR comment, writes the step summary, and uploads the SARIF to code scanning;
4. the exit code comes from the totals: any error fails the step, and `fail-on-warning: 'true'` extends that to warnings.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/divider-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset=".github/assets/divider-light.svg">
  <img alt="" src=".github/assets/divider-dark.svg" width="100%">
</picture>

## Pinned Scanners

Trivy, Hadolint, Psalm, and PHPStan are pinned to a version and checked against a committed SHA-256 at image build. A mismatch fails the build. ShellCheck comes from Ubuntu's signed apt archive.

| Scanner | Version | Source |
|---------|---------|--------|
| Trivy | 0.77.0 | GitHub release tarball, digest from the Sigstore-signed `checksums.txt` |
| Trivy checks | 2.3.1 | `mirror.gcr.io/aquasec/trivy-checks`, pinned by OCI digest and baked into the image |
| Hadolint | 2.18.0 | GitHub release binary, digest from the release's `checksums.sha256` |
| Psalm | 7.0.0 | GitHub release `psalm.phar`, GPG signature checked when the pin was set |
| PHPStan | 2.4.1 | GitHub release `phpstan.phar`, GPG signature checked when the pin was set |
| ShellCheck | 0.11.0 | Ubuntu 26.04 apt archive (signed by Ubuntu), not pinned |

The scanners and Trivy's checks are baked into the image, so the rule set only changes when this action ships a release. An upstream checks update, good or bad, cannot reach your pipeline between releases.

Dependabot cannot bump Dockerfile ARGs, so a weekly workflow (`.github/workflows/pin-freshness.yml`) verifies new upstream releases, opens a pull request, runs the full AMD64/ARM64 CI and Guards suites, and squash-merges when checks pass. If verification or tests fail, the PR stays open for review.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/divider-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset=".github/assets/divider-light.svg">
  <img alt="" src=".github/assets/divider-dark.svg" width="100%">
</picture>

## Telemetry

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/metrics-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset=".github/assets/metrics-light.svg">
  <img alt="ghas-free-pack verified action telemetry" src=".github/assets/metrics-dark.svg" width="100%">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/divider-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset=".github/assets/divider-light.svg">
  <img alt="" src=".github/assets/divider-dark.svg" width="100%">
</picture>

## Reference

<details>
<summary><strong>Inputs and directory pruning</strong></summary>

| Input | Default | Description |
|-------|---------|-------------|
| `enable-shellcheck` | `true` | Scan `.sh`, `.bash`, and extensionless POSIX/Bash shebang scripts (non-binary, up to 2 MB) with ShellCheck |
| `enable-hadolint` | `true` | Scan `Dockerfile*` with Hadolint |
| `enable-trivy` | `true` | Scan `.tf` and `.tofu` (OpenTofu) files with Trivy |
| `enable-tfsec` | | Deprecated alias for `enable-trivy`. Still honored, with a warning in the log |
| `enable-psalm` | `true` | Scan `.php` files for security vulnerabilities (SQLi, XSS, cmd injection) with Psalm taint analysis. Respects a repo `psalm.xml` / `psalm.xml.dist` or uses an ephemeral taint-only config |
| `enable-phpstan` | `false` | Scan `.php` files for type and logic errors with PHPStan. Opt-in, because PHP projects usually want a tuned `phpstan.neon`; one in your repo root is respected |
| `fail-on-warning` | `false` | Also fail the check on warning-level findings |
| `phpstan-level` | `5` | PHPStan strictness 0-9 when no `phpstan.neon` exists |
| `emit-annotations` | `true` | Emit inline GitHub Actions workflow annotations (`::error` / `::warning`, capped at 10 per level per step) |
| `changed-files-only` | `false` | On `pull_request` events, report only findings in PR changed files (GitHub API with `git diff` fallback). Trivy and Psalm still scan at workspace scope for cross-file accuracy; non-PR events fall back to full-repo results |
| `exclude-paths` | `''` | Comma- or newline-separated repo-relative glob patterns (for example `legacy/**,scripts/vendor/*.sh`) excluded from scanning and final results |
| `github-token` | `${{ github.token }}` | Token for the PR comment, changed-files API lookup, and SARIF upload |

`node_modules`, `vendor`, `.terraform`, and `.git` are skipped when looking for files. Trivy still follows your `module` blocks into `.terraform/modules` if you ran `terraform init` earlier in the job, and a finding inside a downloaded module is reported on the innermost `module` call in your own code, with the module file and line in the message. Remote modules that are not in `.terraform/modules` are downloaded during the scan, as tfsec did.

</details>

<details>
<summary><strong>Limitations</strong></summary>

- Linux AMD64 and ARM64 are supported. Docker selects the matching image from the published multi-platform manifest. Other architectures and Windows/macOS runners are not supported by this Docker action.
- Trivy only scans Terraform here. Hadolint already covers Dockerfiles, and Kubernetes, CloudFormation, and Helm are not wired up.
- PHP security taint analysis is handled by Psalm (enabled by default). PHPStan checks type and logic errors and stays opt-in (`enable-phpstan: 'true'`).

</details>

<details>
<summary><strong>Migrating from enable-tfsec (v1.0.x)</strong></summary>

Renaming `enable-tfsec` to `enable-trivy` silences the deprecation warning introduced in 1.1.0. Existing workflows keep working.

```diff
       - uses: Booyaka101/ghas-free-pack@v1
         with:
-          enable-tfsec: 'true'
+          enable-trivy: 'true'
```

See [CHANGELOG.md](CHANGELOG.md) for rule ID and severity differences between tfsec and Trivy (for example, `AVD-AWS-0107` vs `AWS-0107`).

</details>

<details>
<summary><strong>Local verification and ARM64 cross-builds</strong></summary>

Requires Docker Desktop and Node:

```powershell
npm ci               # TypeScript compiler, Node types, and ajv for SARIF schema validation
npm run typecheck
npm run build
.\test\run-local.ps1
```

This builds the image and runs it against `test/fixtures/` (deliberately vulnerable Shell, Dockerfile, Terraform, and PHP files) with a mocked GitHub API (`test/mock-github.ts`). Then:

- `assert.ts` checks the acceptance criteria: Hadolint `DL3002`, ShellCheck `SC2163`, the open SSH ingress flagged by Trivy as `AWS-0107` at HIGH and reported as an error, Trivy's findings matching the recording in `test/fixtures/trivy.json`, Psalm taint detections (`TaintedSql`, `TaintedHtml`, `TaintedShell`), fingerprints matching codeql-action's, and a posted PR comment with the summary table;
- `validate-sarif.ts` validates the SARIF against the official 2.1.0 JSON schema;
- `image-checks.ts` runs the image offline with `HOME=/github/home` as GitHub does, and checks the `enable-tfsec` alias, that the baked checks bundle is used, the module-call reporting (`test/module-fixture/`), `vendor/` skipping, Psalm's read-only and missing-autoloader fallback paths, shebang and `.tofu` discovery, `exclude-paths`, inline annotations, offline `git diff` fallback, `push` fallback, and docs-only empty SARIF;
- `pr-diff-check.ts` runs the worked PR-diff example against `test/mock-github.ts` (`/pulls/42/files` and HTTP 403 SARIF upload) to confirm changed-file filtering, PR comment scope headers, and inline annotations;
- `tamper-check.ts` rebuilds the image with each pinned digest replaced by zeros and expects every build to fail;
- `platform-checks.ts` checks the image architecture, Node runtime architecture, and executes all five scanners offline. CI runs the full harness on native AMD64 and ARM64 Linux runners, including architecture-specific tampered pins.
- `filters-and-annotations.test.ts` runs unit and integration tests for glob matching, shebang probing, annotation escaping/capping, GitHub API pagination, and `git diff` filtering.

For a local ARM64 cross-build on an AMD64 Docker Desktop host:

```powershell
npm run build:test
docker build --platform linux/arm64 -t ghas-free-pack:arm64 .
node dist-test/test/platform-checks.js ghas-free-pack:arm64 arm64
node dist-test/test/image-checks.js ghas-free-pack:arm64
node dist-test/test/tamper-check.js arm64
```

Cross-building requires ARM64 emulation (included in Docker Desktop). Release publishing uses Buildx to push `linux/amd64` and `linux/arm64` together. Hadolint and Trivy have separate committed SHA-256 pins per architecture; the PHPStan and Psalm PHARs and the pinned Trivy checks bundle are shared. No checksum is fetched at build time. After pushing, publishing verifies the immutable image digest contains exactly one Linux manifest per supported architecture, allowing Buildx attestations. Run `npm test` for the manifest validator, filter, annotation, and pin-refresh regression tests. This post-push check reports failures but cannot undo a push.

Artifacts land in `test/out/`. CI runs the same steps on every pull request.

</details>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/divider-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset=".github/assets/divider-light.svg">
  <img alt="" src=".github/assets/divider-dark.svg" width="100%">
</picture>

## License

MIT for this action's own code (see [LICENSE](LICENSE)). The scanners keep their own licenses.

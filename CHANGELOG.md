# Changelog

## 1.6.0 - 2027-01-02

### Changed

- Migrated all action modules (`src/comment.ts`, `src/filters.ts`, `src/fingerprints.ts`, `src/github.ts`, `src/psalm-config.ts`, `src/sarif.ts`), shared type declarations (`src/types.d.ts`), `scripts/refresh-pins.ts`, and all 11 test and harness scripts under `test/` to strict TypeScript (`strict: true`, `noUnusedLocals: true`, `noUnusedParameters: true`, `module: NodeNext`, `target: ES2022`).
- Consolidated dev and test dependencies (`typescript`, `@types/node`, `ajv`) into a root `package.json` and `package-lock.json` (removing `test/package.json` and `test/package-lock.json`) and pointed `guards.yml` lockfile audits at the repository root.
- Committed compiled runtime outputs under `dist/` (`dist/src/*.js`, `dist/scripts/refresh-pins.js`, `dist/test/manifest-checks.js`) so Docker image builds, `pin-freshness.yml`, and `publish-image.yml` remain zero-install and network-free for Node.
- Added `npm run typecheck`, clean `npm run build` / `npm run build:test`, and `git diff --exit-code dist/` checks to CI, plus unit tests in `test/fingerprints-and-psalm.test.ts`.

### Fixed

- Guarded `new URL()` errors and multi-byte UTF-8 response buffering in `src/github.ts` (and `test/mock-github.ts`), rejected leading-dash git ref candidates with explicit `--` separators in `gitChangedFiles`, prevented root `/` workspace prefix stripping in `stripWorkspacePrefix`, clamped non-finite line numbers with `parsePositiveLine`, guarded missing SARIF locations in `addFingerprints` and `buildMarkdown` plus missing PR numbers in `uploadSarif`, and validated missing or flag-like `--output-json` arguments in `scripts/refresh-pins.ts`.

## 1.5.0 - 2027-01-01

### Added

- Inline PR diff annotations via GitHub Actions workflow commands (`emit-annotations`, default `'true'`). `src/comment.js` emits `::error file=...,line=...,title=...::` and `::warning ...` before token/API checks so private repos without GHAS still receive inline annotations on PR diffs when SARIF upload returns HTTP 403. Errors emit before warnings, capped at 10 error annotations and 10 warning annotations per step with a single truncation `::notice::`, and `%`, `\r`, `\n` (plus `:` and `,` in property values) are percent-escaped.
- Opt-in `changed-files-only` input (default `'false'`). On `pull_request` events, `src/github.js` resolves changed files via `GET /repos/{owner}/{repo}/pulls/{pr}/files?per_page=100` with pagination (using new filenames for renames and skipping removed files), falling back to `git diff --name-only -z --diff-filter=ACMR <base>...HEAD` when offline or when the API is unavailable. Non-PR events log a notice and scan the full repo. Trivy and Psalm keep running at workspace scope for cross-file module and taint accuracy, then `src/sarif.js` filters merged results by normalized `%SRCROOT%` URI before recomputing `counts.json` and exit code. PR comments note the changed-file scope in the header when active.
- Configurable `exclude-paths` input (default `''`) accepting comma- or newline-separated repo-relative glob patterns applied during scanner discovery and final SARIF filtering via `src/filters.js`, while preserving `.git`, `node_modules`, `vendor`, and `.terraform` pruning.
- Extensionless POSIX/Bash shebang script discovery for ShellCheck (regular non-binary files up to 2 MB, skipping `.sh`, `.bash`, `.php`, `.tf`, `.tofu`, and `Dockerfile*`) and OpenTofu `*.tofu` discovery for Trivy (`--misconfig-scanners terraform`).
- Shared GitHub REST helper in `src/github.js`, path/glob/shebang helper in `src/filters.js`, unit/integration tests in `test/filters-and-annotations.test.js`, offline container discovery/exclusion/fallback checks in `test/image-checks.js`, and a worked-example container E2E test in `test/pr-diff-check.js` against `test/mock-github.js` (`/pulls/N/files` and HTTP 403 SARIF upload).

### Changed

- Updated `README.md` release links, scanner coverage notes, inputs table, and local verification documentation for v1.5.0.

## 1.4.2 - 2026-12-30

### Fixed

- Escaped backslashes before pipes in `mdEscape` (`src/comment.js`), normalized lone carriage returns, and truncated before escaping so long findings cannot end in a dangling backslash before a table delimiter.

### Changed

- Includes the verified Hadolint and PHPStan pin refresh from #28.

## 1.4.1 - 2026-12-21

### Changed

- Refreshed Trivy from 0.76.2 to 0.77.0 (`gh release verify-asset` verified against `v0.77.0`), Hadolint from 2.15.1 to 2.17.0 (verified against `checksums.sha256` and release asset digests), and PHPStan from 2.3.7 to 2.4.0 (GPG signature verified against `CA7C2C7A30C8E8E1274A847651C67305FFC2E5C0`).
- Automated `pin-freshness.yml` with `scripts/refresh-pins.js` to verify new upstream scanner releases, open or update a pull request on `chore/refresh-scanner-pins`, run the full AMD64/ARM64 CI and Guards workflows via `workflow_call`, and squash-merge when checks pass. PRs that fail verification checks stay open with a failure comment.

## 1.4.0 - 2026-12-06

### Added

- PHP security taint analysis with Psalm 7.0.0 (`enable-psalm`, on by default). Detects tainted data flows to SQL, HTML/XSS, shell execution, SSRF, file, eval, unserialize and other sinks without requiring Composer dependencies or writing to the workspace.
- New input `enable-psalm` (default `'true'`). Uses a repository `psalm.xml` or `psalm.xml.dist` when present (falling back to an ephemeral taint-only config if the repo config fails on a missing autoloader), filters Psalm output strictly to security/taint rules so type-level issues do not duplicate PHPStan or fail builds when `vendor/` is absent, and preserves normalized `codeFlows` with `%SRCROOT%` URIs in the merged SARIF.
- Psalm `psalm.phar` 7.0.0 is SHA-256 pinned in `Dockerfile` (GPG signature verified against `54F5DF0E979A94C40DEDE5E599BF4D9A33D65E1E` when set), checked in `test/tamper-check.js` and `test/platform-checks.js`, and covered by taint fixtures and regression tests in `test/fixtures/php/vulnerable.php`, `test/assert.js` and `test/image-checks.js`.

## 1.3.0 - 2026-11-03

### Added

- Linux ARM64 container support with separate committed Hadolint and Trivy
  checksums; unsupported target architectures fail explicitly.
- Native AMD64/ARM64 end-to-end CI, offline scanner executable checks, and
  architecture-specific tamper checks. Release publishing builds a multi-platform
  image without changing stable/prerelease tag promotion rules.
- Verify the pushed image index by immutable digest, with regression tests for
  missing, duplicate and unexpected platforms and Buildx attestations.

## 1.2.3

### Changed

- Refresh PHPStan to 2.3.4 and Trivy to 0.76.1, retaining checksum verification. The PHPStan release signature was verified when its pin was set.
- Update the test harness's fast-uri dependency to 3.1.9.

## 1.2.2

### Changed

- Trivy is bumped from 0.75.0 to 0.76.0, with its checksum verified against the Sigstore-signed release checksums. The pinned trivy-checks bundle is bumped from 2.2.0 to 2.3.0. Hadolint and PHPStan are unchanged.

## 1.2.1

### Changed

- PHPStan is bumped from 2.2.17 to 2.3.1 (GPG signature of `phpstan.phar` verified against the PHPStan Bot key when the pin was set). Trivy 0.75.0, Hadolint 2.15.1 and trivy-checks 2.2.0 are unchanged.

## 1.2.0

### Changed

- Trivy is bumped from 0.74.0 to 0.75.0 (digest from the Sigstore-signed release checksums) and PHPStan from 2.2.16 to 2.2.17 (GPG signature of `phpstan.phar` verified against the PHPStan Bot key when the pin was set). Hadolint 2.15.1 and trivy-checks 2.2.0 are unchanged.

## 1.1.0

tfsec is replaced by Trivy, and Trivy, Hadolint and PHPStan are now pinned and checksum-verified.

### Changed

- Terraform is scanned by `trivy config` (Trivy 0.74.0) instead of tfsec. tfsec has been merged into Trivy upstream and gets no new checks.
- New input `enable-trivy` (default `true`). `enable-tfsec` still works as an alias and prints a deprecation warning. Setting either one to `'false'` turns Trivy off.
- Trivy, Hadolint 2.15.1 and PHPStan 2.2.16 are downloaded at a fixed version and checked against a committed SHA-256 during the image build. Before this, tfsec and Hadolint came from `latest` and PHPStan from an unpinned Composer install.
- The Trivy checks bundle (trivy-checks 2.2.0) is pinned by digest and baked into the image, so the rule set only changes when this action is released.
- The base image is `ubuntu:26.04` (Node 22, PHP 8.5). Composer and unzip are no longer in the image.

### Fixed

- A finding inside a downloaded Terraform module (`.terraform/modules/...`) is reported on the innermost `module` block in your code. The module file and line are in the message.
- The Terraform scan skips `node_modules` and `vendor` like the other scanners. tfsec scanned them.
- SARIF results carry `primaryLocationLineHash` fingerprints. The action uploads through the REST API, which doesn't add them, so an alert could reappear as a new one after unrelated lines above it moved.
- A prerelease tag no longer moves the `:v1` and `:latest` images, and the `v1` git tag only moves once the release's image is published.

### Upgrading

Nothing to change in your workflow. Two things to expect in code scanning:

- Terraform alerts now come from a tool named `Trivy` with IDs like `AWS-0107`, where tfsec used `AVD-AWS-0107`. Some severities and checks differ too. On this repo's test fixture tfsec rated the open SSH ingress CRITICAL and Trivy rates it HIGH (both fail the check), and tfsec's `AVD-AWS-0088` (unencrypted S3 bucket) has no Trivy counterpart.
- GitHub may keep showing the old tfsec alerts after the first 1.1.0 run. Check `Security → Code scanning`, filter by tool `tfsec`, and dismiss what's left.

Renaming `enable-tfsec` to `enable-trivy` in your workflow silences the warning.

Workflows pinned to `v1.0.1` also move to Trivy, because that release pulls the `:v1` image. They keep working, `enable-tfsec` still applies, and they don't get the deprecation warning. `v1.0.0` builds its own image and is unaffected.

## 1.0.1

- The action pulls a prebuilt image from GHCR instead of building it on every run.

## 1.0.0

- First release: ShellCheck, Hadolint, tfsec and PHPStan merged into one SARIF upload and one PR comment.

# End-to-end local verification of the ghas-free-pack Docker action.
# Builds the image, runs it against test/fixtures with a mocked GitHub API,
# then asserts every acceptance criterion. Requires Docker Desktop + Node.
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot

Remove-Item -Recurse -Force "$PSScriptRoot\out" -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force "$PSScriptRoot\out" | Out-Null

Write-Host "== typecheck and compile TypeScript =="
Push-Location $root
try {
    npm run typecheck
    if ($LASTEXITCODE -ne 0) { throw "npm run typecheck failed" }
    npm run build
    if ($LASTEXITCODE -ne 0) { throw "npm run build failed" }
    npm run build:test
    if ($LASTEXITCODE -ne 0) { throw "npm run build:test failed" }
}
finally {
    Pop-Location
}

$distTest = Join-Path $root 'dist-test\test'

Write-Host "== docker build =="
docker build -t ghas-free-pack:local $root
if ($LASTEXITCODE -ne 0) { throw "docker build failed" }

Write-Host "== starting mock GitHub API on :8899 =="
$mock = Start-Process node -ArgumentList "`"$distTest\mock-github.js`"" -PassThru -WindowStyle Hidden
Start-Sleep -Seconds 1

try {
    Write-Host "== docker run (fixtures as workspace, PR event #1) =="
    docker run --rm `
        -v "$PSScriptRoot\fixtures:/github/workspace" `
        -v "$PSScriptRoot\event.json:/github/event.json:ro" `
        -v "$PSScriptRoot\out:/artifacts" `
        -e GITHUB_WORKSPACE=/github/workspace `
        -e HOME=/github/home `
        -e GITHUB_REPOSITORY=octo-demo/fixture-repo `
        -e GITHUB_EVENT_NAME=pull_request `
        -e GITHUB_EVENT_PATH=/github/event.json `
        -e GITHUB_SHA=0123456789abcdef0123456789abcdef01234567 `
        -e GITHUB_REF=refs/pull/1/merge `
        -e GITHUB_API_URL=http://host.docker.internal:8899 `
        -e GITHUB_STEP_SUMMARY=/artifacts/step-summary.md `
        -e "INPUT_GITHUB-TOKEN=local-test-token" `
        -e "INPUT_ENABLE-PHPSTAN=true" `
        -e GFP_ARTIFACT_DIR=/artifacts `
        ghas-free-pack:local
    $actionExit = $LASTEXITCODE
    Write-Host "== action exit code: $actionExit (1 expected: fixtures contain errors) =="
}
finally {
    Stop-Process -Id $mock.Id -Force -ErrorAction SilentlyContinue
}

$failed = @()
node --test "$distTest\manifest-checks.test.js"
if ($LASTEXITCODE -ne 0) { $failed += 'manifest-checks.test.js' }
node --test "$distTest\refresh-pins.test.js"
if ($LASTEXITCODE -ne 0) { $failed += 'refresh-pins.test.js' }
node --test "$distTest\filters-and-annotations.test.js"
if ($LASTEXITCODE -ne 0) { $failed += 'filters-and-annotations.test.js' }
node --test "$distTest\fingerprints-and-psalm.test.js"
if ($LASTEXITCODE -ne 0) { $failed += 'fingerprints-and-psalm.test.js' }
node "$distTest\platform-checks.js"
if ($LASTEXITCODE -ne 0) { $failed += 'platform-checks.js' }
node "$distTest\assert.js" $actionExit
if ($LASTEXITCODE -ne 0) { $failed += 'assert.js' }
node "$distTest\validate-sarif.js" "$PSScriptRoot\out\results.sarif"
if ($LASTEXITCODE -ne 0) { $failed += 'validate-sarif.js' }
node "$distTest\image-checks.js"
if ($LASTEXITCODE -ne 0) { $failed += 'image-checks.js' }
node "$distTest\pr-diff-check.js" http://host.docker.internal:8898
if ($LASTEXITCODE -ne 0) { $failed += 'pr-diff-check.js' }
node "$distTest\tamper-check.js"
if ($LASTEXITCODE -ne 0) { $failed += 'tamper-check.js' }

if ($failed.Count) { Write-Host "FAILED: $($failed -join ', ')"; exit 1 }
Write-Host "== all suites passed =="
exit 0

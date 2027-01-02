"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.PHPSTAN_GPG_FPR = void 0;
exports.readPins = readPins;
exports.parseChecksums = parseChecksums;
exports.verifyValidsig = verifyValidsig;
exports.applyUpdates = applyUpdates;
exports.formatCommitTitle = formatCommitTitle;
exports.formatPrBody = formatPrBody;
exports.parseArgs = parseArgs;
exports.resolveRepoRoot = resolveRepoRoot;
const node_child_process_1 = require("node:child_process");
const node_crypto_1 = __importDefault(require("node:crypto"));
const node_fs_1 = __importDefault(require("node:fs"));
const node_os_1 = __importDefault(require("node:os"));
const node_path_1 = __importDefault(require("node:path"));
exports.PHPSTAN_GPG_FPR = 'CA7C2C7A30C8E8E1274A847651C67305FFC2E5C0';
const PHPSTAN_KEY_URLS = [
    `https://keys.openpgp.org/vks/v1/by-fingerprint/${exports.PHPSTAN_GPG_FPR}`,
    `https://keyserver.ubuntu.com/pks/lookup?op=get&search=0x${exports.PHPSTAN_GPG_FPR}`
];
const TRIVY_CHECKS_REPO = 'mirror.gcr.io/aquasec/trivy-checks';
const SHA256_RE = /^[0-9a-f]{64}$/;
const OCI_DIGEST_RE = /^sha256:[0-9a-f]{64}$/;
const PIN_KEYS = [
    'TRIVY_VERSION',
    'TRIVY_SHA256',
    'TRIVY_ARM64_SHA256',
    'HADOLINT_VERSION',
    'HADOLINT_SHA256',
    'HADOLINT_ARM64_SHA256',
    'PHPSTAN_VERSION',
    'PHPSTAN_SHA256',
    'TRIVY_CHECKS_DIGEST'
];
function escapeRegex(value) {
    return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}
function readPins(dockerfileText) {
    const pins = {};
    for (const key of PIN_KEYS) {
        const match = dockerfileText.match(new RegExp(`^ARG ${key}=(\\S+)$`, 'm'));
        if (!match) {
            throw new Error(`Missing ARG ${key} in Dockerfile`);
        }
        pins[key] = match[1];
    }
    return pins;
}
function parseChecksums(text) {
    const map = new Map();
    for (const rawLine of text.split(/\r?\n/)) {
        const line = rawLine.trim();
        if (!line)
            continue;
        const match = line.match(/^([0-9a-fA-F]{64})\s+\*?(\S+)$/);
        if (!match) {
            throw new Error(`Malformed checksum line: ${rawLine}`);
        }
        const filename = match[2].replace(/^\.\//, '');
        map.set(filename, match[1].toLowerCase());
    }
    if (map.size === 0) {
        throw new Error('Checksum file is empty');
    }
    return map;
}
function verifyValidsig(gpgStatusText, expectedFingerprint) {
    const target = expectedFingerprint.toUpperCase();
    for (const line of gpgStatusText.split(/\r?\n/)) {
        const parts = line.trim().split(/\s+/);
        if (parts[0] !== '[GNUPG:]' || parts[1] !== 'VALIDSIG')
            continue;
        const signingFpr = (parts[2] || '').toUpperCase();
        const primaryFpr = (parts[11] || '').toUpperCase();
        if (signingFpr === target || primaryFpr === target) {
            return true;
        }
    }
    throw new Error(`No VALIDSIG status line matched fingerprint ${target}`);
}
function replaceExactlyOnce(text, regex, replacement, label) {
    const global = new RegExp(regex.source, regex.flags.includes('g') ? regex.flags : regex.flags + 'g');
    const matches = text.match(global);
    if (!matches || matches.length !== 1) {
        throw new Error(`Expected exactly 1 match for ${label}, found ${matches ? matches.length : 0}`);
    }
    return text.replace(regex, replacement);
}
function setArg(text, name, value) {
    return replaceExactlyOnce(text, new RegExp(`^ARG ${escapeRegex(name)}=\\S+$`, 'm'), `ARG ${name}=${value}`, `ARG ${name}`);
}
function setReadmeRow(text, label, version) {
    return replaceExactlyOnce(text, new RegExp(`^(\\| ${escapeRegex(label)} \\| )([^|]+?)( \\|)`, 'm'), `$1${version}$3`, `README row ${label}`);
}
function applyUpdates(dockerfileText, readmeText, updates) {
    const current = readPins(dockerfileText);
    let dockerfile = dockerfileText;
    let readme = readmeText;
    const changes = [];
    if (updates.trivy && updates.trivy.version !== current.TRIVY_VERSION) {
        dockerfile = setArg(dockerfile, 'TRIVY_VERSION', updates.trivy.version);
        dockerfile = setArg(dockerfile, 'TRIVY_SHA256', updates.trivy.amd64Sha256);
        dockerfile = setArg(dockerfile, 'TRIVY_ARM64_SHA256', updates.trivy.arm64Sha256);
        readme = setReadmeRow(readme, 'Trivy', updates.trivy.version);
        changes.push({
            scanner: 'Trivy',
            from: current.TRIVY_VERSION,
            to: updates.trivy.version,
            verification: 'tarballs and checksums.txt verified with `gh release verify-asset`',
            digests: {
                TRIVY_SHA256: updates.trivy.amd64Sha256,
                TRIVY_ARM64_SHA256: updates.trivy.arm64Sha256
            }
        });
    }
    if (updates.hadolint && updates.hadolint.version !== current.HADOLINT_VERSION) {
        dockerfile = setArg(dockerfile, 'HADOLINT_VERSION', updates.hadolint.version);
        dockerfile = setArg(dockerfile, 'HADOLINT_SHA256', updates.hadolint.amd64Sha256);
        dockerfile = setArg(dockerfile, 'HADOLINT_ARM64_SHA256', updates.hadolint.arm64Sha256);
        readme = setReadmeRow(readme, 'Hadolint', updates.hadolint.version);
        changes.push({
            scanner: 'Hadolint',
            from: current.HADOLINT_VERSION,
            to: updates.hadolint.version,
            verification: 'linux binaries verified against `checksums.sha256` and release asset digests',
            digests: {
                HADOLINT_SHA256: updates.hadolint.amd64Sha256,
                HADOLINT_ARM64_SHA256: updates.hadolint.arm64Sha256
            }
        });
    }
    if (updates.phpstan && updates.phpstan.version !== current.PHPSTAN_VERSION) {
        dockerfile = setArg(dockerfile, 'PHPSTAN_VERSION', updates.phpstan.version);
        dockerfile = setArg(dockerfile, 'PHPSTAN_SHA256', updates.phpstan.sha256);
        readme = setReadmeRow(readme, 'PHPStan', updates.phpstan.version);
        changes.push({
            scanner: 'PHPStan',
            from: current.PHPSTAN_VERSION,
            to: updates.phpstan.version,
            verification: `GPG signature verified against \`${exports.PHPSTAN_GPG_FPR}\``,
            digests: {
                PHPSTAN_SHA256: updates.phpstan.sha256
            }
        });
    }
    if (updates.trivyChecks && updates.trivyChecks.digest !== current.TRIVY_CHECKS_DIGEST) {
        dockerfile = setArg(dockerfile, 'TRIVY_CHECKS_DIGEST', updates.trivyChecks.digest);
        dockerfile = replaceExactlyOnce(dockerfile, /(Bake trivy-checks )(\d+\.\d+\.\d+)/, `$1${updates.trivyChecks.version}`, 'Dockerfile trivy-checks comment');
        readme = setReadmeRow(readme, 'Trivy checks', updates.trivyChecks.version);
        changes.push({
            scanner: 'trivy-checks',
            from: current.TRIVY_CHECKS_DIGEST,
            to: updates.trivyChecks.digest,
            version: updates.trivyChecks.version,
            verification: `manifest digest inspected from \`${TRIVY_CHECKS_REPO}:${updates.trivyChecks.version}\``,
            digests: {
                TRIVY_CHECKS_DIGEST: updates.trivyChecks.digest
            }
        });
    }
    return { dockerfile, readme, changes };
}
function joinNames(names) {
    if (names.length === 1)
        return names[0];
    if (names.length === 2)
        return `${names[0]} and ${names[1]}`;
    return `${names.slice(0, -1).join(', ')} and ${names[names.length - 1]}`;
}
function formatCommitTitle(changes) {
    if (changes.length === 0)
        return '';
    if (changes.length === 1) {
        const item = changes[0];
        const target = item.version || item.to;
        return `fix: refresh verified ${item.scanner} pin to ${target}`;
    }
    return `fix: refresh verified ${joinNames(changes.map((c) => c.scanner))} pins`;
}
function formatPrBody(changes) {
    const lines = [
        'Automated scanner pin refresh from `pin-freshness.yml`.',
        '',
        '## Updated pins',
        ''
    ];
    for (const item of changes) {
        const label = item.version ? `${item.scanner} ${item.version}` : item.scanner;
        lines.push(`- ${label}: \`${item.from}\` -> \`${item.to}\` (${item.verification})`);
    }
    lines.push('', '## Verification', '', 'This PR is checked by the full AMD64 and ARM64 CI suite and Guards workflow before auto-merge. If any check fails, the PR stays open for manual review.');
    return lines.join('\n') + '\n';
}
function run(cmd, args, options) {
    return (0, node_child_process_1.execFileSync)(cmd, args, { ...options, encoding: 'utf8' });
}
function sleepMs(ms) {
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}
function fetchRelease(repo) {
    const raw = run('gh', ['release', 'view', '-R', repo, '--json', 'tagName,assets']);
    const release = JSON.parse(raw);
    return {
        repo,
        tagName: release.tagName,
        version: release.tagName.replace(/^v/, ''),
        assets: Array.isArray(release.assets) ? release.assets : []
    };
}
function downloadAndHash(url, dest) {
    run('curl', ['-fsSL', '-o', dest, url]);
    const hash = node_crypto_1.default.createHash('sha256');
    const fd = node_fs_1.default.openSync(dest, 'r');
    try {
        const buf = Buffer.allocUnsafe(64 * 1024);
        let read = 0;
        while ((read = node_fs_1.default.readSync(fd, buf, 0, buf.length, null)) > 0) {
            hash.update(buf.subarray(0, read));
        }
    }
    finally {
        node_fs_1.default.closeSync(fd);
    }
    return hash.digest('hex');
}
function assertAssetDigest(release, assetName, sha256) {
    if (!SHA256_RE.test(sha256)) {
        throw new Error(`Invalid sha256 digest for ${assetName}: ${sha256}`);
    }
    const asset = release.assets.find((a) => a.name === assetName);
    if (asset && typeof asset.digest === 'string' && asset.digest.startsWith('sha256:')) {
        const expected = asset.digest.slice('sha256:'.length).toLowerCase();
        if (expected !== sha256.toLowerCase()) {
            throw new Error(`GitHub asset digest mismatch for ${assetName}: expected ${expected}, got ${sha256}`);
        }
    }
}
function downloadChecksumsVerified(release, checksumsName, assetNames, tmpDir, verifyAttestation) {
    const base = `https://github.com/${release.repo}/releases/download/${release.tagName}`;
    const checksumsPath = node_path_1.default.join(tmpDir, checksumsName);
    const checksumsSha = downloadAndHash(`${base}/${checksumsName}`, checksumsPath);
    if (verifyAttestation) {
        run('gh', ['release', 'verify-asset', '-R', release.repo, release.tagName, checksumsPath]);
    }
    assertAssetDigest(release, checksumsName, checksumsSha);
    const checksums = parseChecksums(node_fs_1.default.readFileSync(checksumsPath, 'utf8'));
    const hashes = {};
    for (const name of assetNames) {
        const expected = checksums.get(name);
        if (!expected) {
            throw new Error(`${checksumsName} for ${release.repo} ${release.tagName} is missing ${name}`);
        }
        const dest = node_path_1.default.join(tmpDir, name);
        const actual = downloadAndHash(`${base}/${name}`, dest);
        if (verifyAttestation) {
            run('gh', ['release', 'verify-asset', '-R', release.repo, release.tagName, dest]);
        }
        if (actual !== expected) {
            throw new Error(`Checksum mismatch for ${name}: expected ${expected}, got ${actual}`);
        }
        assertAssetDigest(release, name, actual);
        hashes[name] = actual;
    }
    return hashes;
}
function verifyPhpstan(release, tmpDir) {
    const base = `https://github.com/${release.repo}/releases/download/${release.tagName}`;
    const pharPath = node_path_1.default.join(tmpDir, 'phpstan.phar');
    const ascPath = node_path_1.default.join(tmpDir, 'phpstan.phar.asc');
    const keyPath = node_path_1.default.join(tmpDir, 'phpstan-bot.asc');
    const gnupgHome = node_path_1.default.join(tmpDir, 'gnupg');
    node_fs_1.default.mkdirSync(gnupgHome, { mode: 0o700 });
    const sha256 = downloadAndHash(`${base}/phpstan.phar`, pharPath);
    downloadAndHash(`${base}/phpstan.phar.asc`, ascPath);
    let lastErr;
    let imported = false;
    for (const keyUrl of PHPSTAN_KEY_URLS) {
        try {
            downloadAndHash(keyUrl, keyPath);
            run('gpg', ['--batch', '--import', keyPath], {
                env: { ...process.env, GNUPGHOME: gnupgHome }
            });
            imported = true;
            break;
        }
        catch (err) {
            lastErr = err;
        }
    }
    if (!imported) {
        const msg = lastErr instanceof Error ? lastErr.message : 'unknown';
        throw new Error(`Failed to fetch PHPStan GPG key ${exports.PHPSTAN_GPG_FPR}: ${msg}`);
    }
    const status = run('gpg', ['--batch', '--status-fd', '1', '--verify', ascPath, pharPath], {
        env: { ...process.env, GNUPGHOME: gnupgHome }
    });
    verifyValidsig(status, exports.PHPSTAN_GPG_FPR);
    assertAssetDigest(release, 'phpstan.phar', sha256);
    return { version: release.version, sha256 };
}
function inspectTrivyChecksDigest(version) {
    const ref = `${TRIVY_CHECKS_REPO}:${version}`;
    const delays = [5000, 15000];
    let lastErr;
    for (let attempt = 0; attempt <= delays.length; attempt++) {
        try {
            const digest = run('docker', [
                'buildx',
                'imagetools',
                'inspect',
                ref,
                '--format',
                '{{.Manifest.Digest}}'
            ]).trim();
            if (!OCI_DIGEST_RE.test(digest)) {
                throw new Error(`Unexpected digest for ${ref}: ${digest}`);
            }
            return digest;
        }
        catch (err) {
            lastErr = err;
            if (attempt < delays.length) {
                const msg = err instanceof Error ? err.message : String(err);
                console.warn(`Retry ${attempt + 1} for ${ref} after error: ${msg}`);
                sleepMs(delays[attempt]);
            }
        }
    }
    throw lastErr;
}
function writeJsonOutput(outputPath, payload) {
    if (!outputPath)
        return;
    node_fs_1.default.mkdirSync(node_path_1.default.dirname(node_path_1.default.resolve(outputPath)), { recursive: true });
    node_fs_1.default.writeFileSync(outputPath, JSON.stringify(payload, null, 2) + '\n', 'utf8');
}
function parseArgs(argv) {
    const opts = { checkOnly: false, outputJson: null };
    for (let i = 0; i < argv.length; i++) {
        if (argv[i] === '--check-only') {
            opts.checkOnly = true;
        }
        else if (argv[i] === '--output-json') {
            const value = argv[i + 1];
            if (!value || value.startsWith('-')) {
                throw new Error('--output-json requires a file path');
            }
            opts.outputJson = value;
            i++;
        }
        else {
            throw new Error(`Unknown argument: ${argv[i]}`);
        }
    }
    return opts;
}
function resolveRepoRoot() {
    const parent = node_path_1.default.resolve(__dirname, '..');
    return node_fs_1.default.existsSync(node_path_1.default.join(parent, 'Dockerfile')) ? parent : node_path_1.default.resolve(parent, '..');
}
function main() {
    const opts = parseArgs(process.argv.slice(2));
    const root = resolveRepoRoot();
    const dockerfilePath = node_path_1.default.join(root, 'Dockerfile');
    const readmePath = node_path_1.default.join(root, 'README.md');
    const dockerfileText = node_fs_1.default.readFileSync(dockerfilePath, 'utf8');
    const readmeText = node_fs_1.default.readFileSync(readmePath, 'utf8');
    const pins = readPins(dockerfileText);
    const trivy = fetchRelease('aquasecurity/trivy');
    const hadolint = fetchRelease('hadolint/hadolint');
    const phpstan = fetchRelease('phpstan/phpstan');
    const trivyChecks = fetchRelease('aquasecurity/trivy-checks');
    const checksDigest = inspectTrivyChecksDigest(trivyChecks.version);
    const stale = {
        trivy: trivy.version !== pins.TRIVY_VERSION,
        hadolint: hadolint.version !== pins.HADOLINT_VERSION,
        phpstan: phpstan.version !== pins.PHPSTAN_VERSION,
        trivyChecks: checksDigest !== pins.TRIVY_CHECKS_DIGEST
    };
    console.log(`Trivy: pinned ${pins.TRIVY_VERSION}, latest ${trivy.version}${stale.trivy ? ' (stale)' : ' (current)'}`);
    console.log(`Hadolint: pinned ${pins.HADOLINT_VERSION}, latest ${hadolint.version}${stale.hadolint ? ' (stale)' : ' (current)'}`);
    console.log(`PHPStan: pinned ${pins.PHPSTAN_VERSION}, latest ${phpstan.version}${stale.phpstan ? ' (stale)' : ' (current)'}`);
    console.log(`trivy-checks (${trivyChecks.version}): pinned ${pins.TRIVY_CHECKS_DIGEST}, latest ${checksDigest}${stale.trivyChecks ? ' (stale)' : ' (current)'}`);
    if (opts.checkOnly) {
        const anyStale = Object.values(stale).some(Boolean);
        writeJsonOutput(opts.outputJson, { changed: anyStale, title: '', body: '', changes: [] });
        return;
    }
    const updates = {};
    if (Object.values(stale).some(Boolean)) {
        const tmpDir = node_fs_1.default.mkdtempSync(node_path_1.default.join(node_os_1.default.tmpdir(), 'ghas-pin-refresh-'));
        try {
            if (stale.trivy) {
                const amd64Name = `trivy_${trivy.version}_Linux-64bit.tar.gz`;
                const arm64Name = `trivy_${trivy.version}_Linux-ARM64.tar.gz`;
                const hashes = downloadChecksumsVerified(trivy, `trivy_${trivy.version}_checksums.txt`, [amd64Name, arm64Name], tmpDir, true);
                updates.trivy = {
                    version: trivy.version,
                    amd64Sha256: hashes[amd64Name],
                    arm64Sha256: hashes[arm64Name]
                };
            }
            if (stale.hadolint) {
                const hashes = downloadChecksumsVerified(hadolint, 'checksums.sha256', ['hadolint-linux-x86_64', 'hadolint-linux-arm64'], tmpDir, false);
                updates.hadolint = {
                    version: hadolint.version,
                    amd64Sha256: hashes['hadolint-linux-x86_64'],
                    arm64Sha256: hashes['hadolint-linux-arm64']
                };
            }
            if (stale.phpstan) {
                updates.phpstan = verifyPhpstan(phpstan, tmpDir);
            }
            if (stale.trivyChecks) {
                updates.trivyChecks = { version: trivyChecks.version, digest: checksDigest };
            }
        }
        finally {
            node_fs_1.default.rmSync(tmpDir, { recursive: true, force: true });
        }
    }
    const result = applyUpdates(dockerfileText, readmeText, updates);
    const changed = result.changes.length > 0;
    if (changed) {
        node_fs_1.default.writeFileSync(dockerfilePath, result.dockerfile, 'utf8');
        node_fs_1.default.writeFileSync(readmePath, result.readme, 'utf8');
    }
    const payload = {
        changed,
        title: formatCommitTitle(result.changes),
        body: changed ? formatPrBody(result.changes) : '',
        changes: result.changes
    };
    writeJsonOutput(opts.outputJson, payload);
    console.log(changed ? `Updated ${result.changes.length} pin(s): ${payload.title}` : 'All pins are current.');
}
if (require.main === module) {
    main();
}

"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.relativize = relativize;
exports.filterResults = filterResults;
exports.generateSarif = generateSarif;
const node_fs_1 = __importDefault(require("node:fs"));
const node_path_1 = __importDefault(require("node:path"));
const filters_1 = require("./filters");
const fingerprints_1 = require("./fingerprints");
const github_1 = require("./github");
function readJson(file) {
    try {
        if (!node_fs_1.default.existsSync(file))
            return null;
        const raw = node_fs_1.default.readFileSync(file, 'utf8').trim();
        if (!raw)
            return null;
        return JSON.parse(raw);
    }
    catch (e) {
        const msg = e instanceof Error ? e.message : String(e);
        console.log('::warning::could not parse ' + file + ': ' + msg);
        return null;
    }
}
function relativize(p, workspace) {
    if (!p)
        return 'unknown';
    return (0, filters_1.stripWorkspacePrefix)(p, workspace);
}
function scLevel(level) {
    if (level === 'error')
        return 'error';
    if (level === 'warning')
        return 'warning';
    return 'note';
}
function severityLevel(severity) {
    const s = String(severity || '').toUpperCase();
    if (s === 'CRITICAL' || s === 'HIGH')
        return 'error';
    if (s === 'MEDIUM')
        return 'warning';
    return 'note';
}
function makeResult(ruleId, level, message, uri, startLine, workspace) {
    const parsedLine = typeof startLine === 'number' ? Math.trunc(startLine) : parseInt(String(startLine ?? ''), 10);
    return {
        ruleId: String(ruleId),
        level,
        message: { text: String(message) },
        locations: [
            {
                physicalLocation: {
                    artifactLocation: { uri: relativize(uri, workspace), uriBaseId: '%SRCROOT%' },
                    region: { startLine: Math.max(1, parsedLine || 1) }
                }
            }
        ]
    };
}
function makeRun(name, informationUri, results, helpUriFor) {
    const ruleIds = {};
    for (const r of results)
        ruleIds[r.ruleId] = true;
    const rules = Object.keys(ruleIds)
        .sort()
        .map((id) => {
        const rule = { id, name: id.replace(/[^A-Za-z0-9]/g, '') };
        const help = helpUriFor(id);
        if (help)
            rule.helpUri = help;
        return rule;
    });
    return {
        tool: {
            driver: {
                name,
                informationUri,
                rules
            }
        },
        columnKind: 'utf16CodeUnits',
        originalUriBaseIds: { '%SRCROOT%': { uri: 'file:///github/workspace/' } },
        results
    };
}
function filterResults(results, excludeMatchers, changedSet) {
    if (!excludeMatchers.length && !changedSet)
        return { kept: results, dropped: 0 };
    const kept = [];
    let dropped = 0;
    for (const r of results) {
        const loc = r.locations && r.locations[0] && r.locations[0].physicalLocation;
        const rawUri = (loc && loc.artifactLocation && loc.artifactLocation.uri) || '';
        const rel = (0, filters_1.normalizeRelPath)(rawUri);
        if (excludeMatchers.length && (0, filters_1.isExcluded)(rel, excludeMatchers)) {
            dropped++;
            continue;
        }
        if (changedSet && !changedSet.has(rel)) {
            dropped++;
            continue;
        }
        kept.push(r);
    }
    return { kept, dropped };
}
function normalizeArtifactLocation(uri, workspace) {
    const rel = relativize(uri, workspace);
    if (rel.startsWith('/') || /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(rel)) {
        return { uri: rel };
    }
    return { uri: rel, uriBaseId: '%SRCROOT%' };
}
function normalizeCodeFlows(codeFlows, workspace) {
    if (!Array.isArray(codeFlows) || !codeFlows.length)
        return null;
    return codeFlows.map((cf) => ({
        ...cf,
        threadFlows: (cf.threadFlows || []).map((tf) => ({
            ...tf,
            locations: (tf.locations || []).map((entry) => {
                const pl = entry && entry.location && entry.location.physicalLocation;
                if (!pl || !pl.artifactLocation)
                    return entry;
                return {
                    ...entry,
                    location: {
                        ...entry.location,
                        physicalLocation: {
                            ...pl,
                            artifactLocation: normalizeArtifactLocation(pl.artifactLocation.uri, workspace)
                        }
                    }
                };
            })
        }))
    }));
}
async function generateSarif(options) {
    const opts = options || {};
    const env = opts.env || process.env;
    const workspace = opts.workspace || env.GITHUB_WORKSPACE || process.cwd();
    const tmpDir = opts.tmpDir || '/tmp';
    const inputPath = (name) => node_path_1.default.join(tmpDir, name);
    const excludePatterns = (0, filters_1.parseExcludePatterns)(opts.excludePaths !== undefined ? opts.excludePaths : env['INPUT_EXCLUDE-PATHS'] || '');
    const excludeMatchers = (0, filters_1.compileExcludeMatchers)(excludePatterns);
    const changedOnlyRaw = opts.changedFilesOnly !== undefined
        ? opts.changedFilesOnly
        : env['INPUT_CHANGED-FILES-ONLY'] || 'false';
    const changedOnlyRequested = String(changedOnlyRaw).trim().toLowerCase() === 'true';
    let changed = { active: false, reason: null, files: null, pr: null, source: null };
    if (changedOnlyRequested) {
        if (Array.isArray(opts.changedFiles)) {
            changed = {
                active: true,
                reason: null,
                files: opts.changedFiles.map((f) => (0, filters_1.normalizeRelPath)(f)).filter(Boolean),
                pr: opts.prNumber || null,
                source: 'explicit'
            };
        }
        else {
            changed = await (0, github_1.resolveChangedFiles)(workspace, opts.event || (0, github_1.readEvent)(env), env);
        }
    }
    const changedSet = changed.active && changed.files ? new Set(changed.files) : null;
    const runs = [];
    const counts = { errors: 0, warnings: 0, notes: 0, total: 0, byTool: {} };
    let filteredOut = 0;
    function tally(tool, results) {
        const t = { errors: 0, warnings: 0, notes: 0 };
        for (const r of results) {
            if (r.level === 'error') {
                t.errors++;
                counts.errors++;
            }
            else if (r.level === 'warning') {
                t.warnings++;
                counts.warnings++;
            }
            else {
                t.notes++;
                counts.notes++;
            }
            counts.total++;
        }
        counts.byTool[tool] = t;
    }
    function addRun(name, informationUri, rawResults, helpUriFor) {
        const filtered = filterResults(rawResults, excludeMatchers, changedSet);
        filteredOut += filtered.dropped;
        runs.push(makeRun(name, informationUri, filtered.kept, helpUriFor));
        tally(name, filtered.kept);
    }
    const sc = readJson(inputPath('sc.json'));
    if (sc && Array.isArray(sc)) {
        const results = sc.map((f) => makeResult('SC' + f.code, scLevel(f.level), f.message, f.file, f.line, workspace));
        addRun('ShellCheck', 'https://www.shellcheck.net/', results, (id) => 'https://www.shellcheck.net/wiki/' + id);
    }
    const hd = readJson(inputPath('hd.json'));
    if (hd && Array.isArray(hd)) {
        const results = hd.map((f) => makeResult(f.code, scLevel(f.level), f.message, f.file, f.line, workspace));
        addRun('Hadolint', 'https://github.com/hadolint/hadolint', results, (id) => {
            if (id.startsWith('DL'))
                return 'https://github.com/hadolint/hadolint/wiki/' + id;
            if (id.startsWith('SC'))
                return 'https://www.shellcheck.net/wiki/' + id;
            return null;
        });
    }
    const tv = readJson(inputPath('tv.json'));
    if (tv && Array.isArray(tv.Results)) {
        const helpUris = {};
        const results = [];
        for (const target of tv.Results) {
            // A finding inside a downloaded module has a synthetic Target
            // (<source>/.terraform/modules/...) that is not a repo file. Report it on the
            // innermost module call that is in the repo, the line that pins the module.
            const inRepo = node_fs_1.default.existsSync(node_path_1.default.join(workspace, target.Target));
            for (const m of target.Misconfigurations || []) {
                if (m.Status !== 'FAIL')
                    continue;
                const cause = m.CauseMetadata || {};
                const occurrences = inRepo ? [] : cause.Occurrences || [];
                const call = occurrences.find((o) => o.Filename && node_fs_1.default.existsSync(node_path_1.default.join(workspace, o.Filename))) ||
                    occurrences[occurrences.length - 1];
                const msg = (m.Message || m.Title || m.ID) +
                    (m.Severity ? ' [' + m.Severity + ']' : '') +
                    (call ? ' (in ' + target.Target + (cause.StartLine ? ' line ' + cause.StartLine : '') + ')' : '') +
                    (m.Resolution ? ' Resolution: ' + m.Resolution : '');
                if (m.PrimaryURL)
                    helpUris[m.ID] = m.PrimaryURL;
                const uri = call ? call.Filename : target.Target;
                const line = call ? (call.Location || {}).StartLine : cause.StartLine;
                results.push(makeResult(m.ID, severityLevel(m.Severity), msg, uri, line, workspace));
            }
        }
        addRun('Trivy', 'https://trivy.dev/', results, (id) => helpUris[id] || 'https://avd.aquasec.com/misconfig/' + id.toLowerCase());
    }
    const php = readJson(inputPath('php.json'));
    if (php && php.files) {
        const results = [];
        for (const file of Object.keys(php.files)) {
            const messages = php.files[file].messages || [];
            for (const m of messages) {
                const ruleId = m.identifier || 'phpstan';
                results.push(makeResult(ruleId, 'error', m.message, file, m.line, workspace));
            }
        }
        if (Array.isArray(php.errors)) {
            for (const msg of php.errors) {
                results.push(makeResult('phpstan.internal', 'warning', msg, 'unknown', 1, workspace));
            }
        }
        addRun('PHPStan', 'https://phpstan.org/', results, () => 'https://phpstan.org/error-identifiers');
    }
    const psalm = readJson(inputPath('psalm.sarif'));
    if (psalm && Array.isArray(psalm.runs)) {
        const ruleById = {};
        const helpUris = {};
        const results = [];
        for (const run of psalm.runs) {
            const driverRules = run.tool && run.tool.driver && Array.isArray(run.tool.driver.rules) ? run.tool.driver.rules : [];
            for (const rule of driverRules) {
                if (rule && rule.id)
                    ruleById[rule.id] = rule;
            }
            for (const r of run.results || []) {
                if (Array.isArray(r.suppressions) && r.suppressions.length > 0)
                    continue;
                const ruleMeta = (r.ruleId && ruleById[r.ruleId]) || {};
                const ruleName = ruleMeta.name || String(r.ruleId || 'PsalmSecurity');
                const tags = ruleMeta.properties && Array.isArray(ruleMeta.properties.tags) ? ruleMeta.properties.tags : [];
                // Psalm 7 runs combined analysis by default; keep only security/taint issues
                // so type-level findings do not duplicate PHPStan or fail without vendor/.
                if (tags.indexOf('security') === -1 && !ruleName.startsWith('Tainted'))
                    continue;
                if (ruleMeta.helpUri)
                    helpUris[ruleName] = ruleMeta.helpUri;
                const loc = r.locations && r.locations[0] && r.locations[0].physicalLocation;
                const uri = (loc && loc.artifactLocation && loc.artifactLocation.uri) || 'unknown';
                const line = loc && loc.region && loc.region.startLine;
                const level = r.level === 'warning' || r.level === 'note' ? r.level : 'error';
                let msg = (r.message && r.message.text) || ruleName;
                const flows = normalizeCodeFlows(r.codeFlows, workspace);
                const flowLocs = flows && flows[0] && flows[0].threadFlows && flows[0].threadFlows[0] && flows[0].threadFlows[0].locations;
                if (Array.isArray(flowLocs) && flowLocs.length > 0) {
                    const srcLoc = flowLocs[0] && flowLocs[0].location && flowLocs[0].location.physicalLocation;
                    const srcUri = srcLoc && srcLoc.artifactLocation && srcLoc.artifactLocation.uri;
                    const srcLine = srcLoc && srcLoc.region && srcLoc.region.startLine;
                    const sinkUri = relativize(uri, workspace);
                    const sinkLine = Math.max(1, (typeof line === 'number' ? Math.trunc(line) : parseInt(String(line ?? ''), 10)) || 1);
                    if (srcUri && srcLine && (srcUri !== sinkUri || srcLine !== sinkLine)) {
                        msg += ' (source: ' + srcUri + ':' + srcLine + ')';
                    }
                }
                const res = makeResult(ruleName, level, msg, uri, line, workspace);
                if (flows)
                    res.codeFlows = flows;
                results.push(res);
            }
        }
        addRun('Psalm', 'https://github.com/vimeo/psalm/releases', results, (id) => helpUris[id] || 'https://psalm.dev/docs/running_psalm/issues/' + id + '/');
    }
    (0, fingerprints_1.addFingerprints)(runs, workspace);
    const sarif = {
        $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
        version: '2.1.0',
        runs
    };
    const changedCount = changed.active && changed.files ? changed.files.length : 0;
    const scanMeta = {
        changedFilesOnly: changed.active,
        changedFileCount: changedCount,
        changedFilesSource: changed.source,
        prNumber: changed.pr,
        excludePatterns,
        filteredOut
    };
    if (opts.writeFiles !== false) {
        node_fs_1.default.writeFileSync(inputPath('results.sarif'), JSON.stringify(sarif, null, 2));
        node_fs_1.default.writeFileSync(inputPath('counts.json'), JSON.stringify(counts, null, 2));
        node_fs_1.default.writeFileSync(inputPath('scan-meta.json'), JSON.stringify(scanMeta, null, 2));
    }
    const filterNote = changed.active || filteredOut > 0
        ? ', filtered out ' +
            filteredOut +
            (changed.active ? ', scoped to ' + changedCount + ' changed file(s) via ' + changed.source : '')
        : '';
    console.log('sarif.js: wrote ' +
        inputPath('results.sarif') +
        ' (' +
        runs.length +
        ' run(s), ' +
        counts.total +
        ' finding(s): ' +
        counts.errors +
        ' error, ' +
        counts.warnings +
        ' warning, ' +
        counts.notes +
        ' note' +
        filterNote +
        ')');
    return { sarif, counts, scanMeta };
}
if (require.main === module) {
    generateSarif().catch((e) => {
        console.error(e instanceof Error && e.stack ? e.stack : e);
        process.exit(1);
    });
}

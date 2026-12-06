// sarif.js: merge raw scanner output (/tmp/sc.json, /tmp/hd.json, /tmp/tv.json,
// /tmp/php.json, /tmp/psalm.sarif) into a single SARIF 2.1.0 file at /tmp/results.sarif, plus
// /tmp/counts.json used by entrypoint.sh for the exit code.
// Runs on the image's apt nodejs (Node 22 on Ubuntu 26.04).
'use strict';

const fs = require('fs');
const path = require('path');
const { addFingerprints } = require('./fingerprints');

const WORKSPACE = process.env.GITHUB_WORKSPACE || process.cwd();

function readJson(file) {
  try {
    if (!fs.existsSync(file)) return null;
    const raw = fs.readFileSync(file, 'utf8').trim();
    if (!raw) return null;
    return JSON.parse(raw);
  } catch (e) {
    console.log('::warning::could not parse ' + file + ': ' + e.message);
    return null;
  }
}

function relativize(p) {
  if (!p) return 'unknown';
  let out = String(p).replace(/\\/g, '/');
  const ws = WORKSPACE.replace(/\\/g, '/').replace(/\/+$/, '');
  if (out.indexOf(ws + '/') === 0) out = out.slice(ws.length + 1);
  if (out.indexOf('./') === 0) out = out.slice(2);
  return out;
}

// Map each tool's severity vocabulary onto SARIF's error/warning/note.
function scLevel(level) {
  if (level === 'error') return 'error';
  if (level === 'warning') return 'warning';
  return 'note'; // info, style
}
function severityLevel(severity) {
  const s = String(severity || '').toUpperCase();
  if (s === 'CRITICAL' || s === 'HIGH') return 'error';
  if (s === 'MEDIUM') return 'warning';
  return 'note';
}

function makeResult(ruleId, level, message, uri, startLine) {
  return {
    ruleId: String(ruleId),
    level: level,
    message: { text: String(message) },
    locations: [{
      physicalLocation: {
        artifactLocation: { uri: relativize(uri), uriBaseId: '%SRCROOT%' },
        region: { startLine: Math.max(1, parseInt(startLine, 10) || 1) }
      }
    }]
  };
}

function makeRun(name, informationUri, results, helpUriFor) {
  const ruleIds = {};
  results.forEach(function (r) { ruleIds[r.ruleId] = true; });
  const rules = Object.keys(ruleIds).sort().map(function (id) {
    const rule = { id: id, name: id.replace(/[^A-Za-z0-9]/g, '') };
    const help = helpUriFor(id);
    if (help) rule.helpUri = help;
    return rule;
  });
  return {
    tool: {
      driver: {
        name: name,
        informationUri: informationUri,
        rules: rules
      }
    },
    columnKind: 'utf16CodeUnits',
    originalUriBaseIds: { '%SRCROOT%': { uri: 'file:///github/workspace/' } },
    results: results
  };
}

const runs = [];
const counts = { errors: 0, warnings: 0, notes: 0, total: 0, byTool: {} };

function tally(tool, results) {
  const t = { errors: 0, warnings: 0, notes: 0 };
  results.forEach(function (r) {
    if (r.level === 'error') { t.errors++; counts.errors++; }
    else if (r.level === 'warning') { t.warnings++; counts.warnings++; }
    else { t.notes++; counts.notes++; }
    counts.total++;
  });
  counts.byTool[tool] = t;
}

// ---------------------------------------------------------------- shellcheck
const sc = readJson('/tmp/sc.json');
if (sc && Array.isArray(sc)) {
  const results = sc.map(function (f) {
    return makeResult('SC' + f.code, scLevel(f.level), f.message, f.file, f.line);
  });
  runs.push(makeRun('ShellCheck', 'https://www.shellcheck.net/', results, function (id) {
    return 'https://www.shellcheck.net/wiki/' + id;
  }));
  tally('ShellCheck', results);
}

// ------------------------------------------------------------------ hadolint
const hd = readJson('/tmp/hd.json');
if (hd && Array.isArray(hd)) {
  const results = hd.map(function (f) {
    return makeResult(f.code, scLevel(f.level), f.message, f.file, f.line);
  });
  runs.push(makeRun('Hadolint', 'https://github.com/hadolint/hadolint', results, function (id) {
    if (id.indexOf('DL') === 0) return 'https://github.com/hadolint/hadolint/wiki/' + id;
    if (id.indexOf('SC') === 0) return 'https://www.shellcheck.net/wiki/' + id;
    return null;
  }));
  tally('Hadolint', results);
}

// --------------------------------------------------------------------- trivy
const tv = readJson('/tmp/tv.json');
if (tv && Array.isArray(tv.Results)) {
  const helpUris = {};
  const results = [];
  tv.Results.forEach(function (target) {
    // A finding inside a downloaded module has a synthetic Target
    // (<source>/.terraform/modules/...) that is not a repo file. Report it on the
    // innermost module call that is in the repo, the line that pins the module.
    const inRepo = fs.existsSync(path.join(WORKSPACE, target.Target));
    (target.Misconfigurations || []).forEach(function (m) {
      if (m.Status !== 'FAIL') return;
      const cause = m.CauseMetadata || {};
      const occurrences = inRepo ? [] : cause.Occurrences || [];
      const call = occurrences.find(function (o) {
        return o.Filename && fs.existsSync(path.join(WORKSPACE, o.Filename));
      }) || occurrences.slice(-1)[0];
      const msg = (m.Message || m.Title || m.ID) +
        (m.Severity ? ' [' + m.Severity + ']' : '') +
        (call ? ' (in ' + target.Target + (cause.StartLine ? ' line ' + cause.StartLine : '') + ')' : '') +
        (m.Resolution ? ' Resolution: ' + m.Resolution : '');
      if (m.PrimaryURL) helpUris[m.ID] = m.PrimaryURL;
      const uri = call ? call.Filename : target.Target;
      const line = call ? (call.Location || {}).StartLine : cause.StartLine;
      results.push(makeResult(m.ID, severityLevel(m.Severity), msg, uri, line));
    });
  });
  runs.push(makeRun('Trivy', 'https://trivy.dev/', results, function (id) {
    return helpUris[id] || 'https://avd.aquasec.com/misconfig/' + id.toLowerCase();
  }));
  tally('Trivy', results);
}

// ------------------------------------------------------------------- phpstan
const php = readJson('/tmp/php.json');
if (php && php.files) {
  const results = [];
  Object.keys(php.files).forEach(function (file) {
    const messages = php.files[file].messages || [];
    messages.forEach(function (m) {
      const ruleId = m.identifier || 'phpstan';
      results.push(makeResult(ruleId, 'error', m.message, file, m.line));
    });
  });
  if (Array.isArray(php.errors)) {
    php.errors.forEach(function (msg) {
      results.push(makeResult('phpstan.internal', 'warning', msg, 'unknown', 1));
    });
  }
  runs.push(makeRun('PHPStan', 'https://phpstan.org/', results, function () {
    return 'https://phpstan.org/error-identifiers';
  }));
  tally('PHPStan', results);
}

// --------------------------------------------------------------------- psalm
function normalizeArtifactLocation(uri) {
  const rel = relativize(uri);
  if (rel.indexOf('/') === 0 || /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(rel)) {
    return { uri: rel };
  }
  return { uri: rel, uriBaseId: '%SRCROOT%' };
}

function normalizeCodeFlows(codeFlows) {
  if (!Array.isArray(codeFlows) || !codeFlows.length) return null;
  return codeFlows.map(function (cf) {
    return Object.assign({}, cf, {
      threadFlows: (cf.threadFlows || []).map(function (tf) {
        return Object.assign({}, tf, {
          locations: (tf.locations || []).map(function (entry) {
            const pl = entry && entry.location && entry.location.physicalLocation;
            if (!pl || !pl.artifactLocation) return entry;
            return Object.assign({}, entry, {
              location: Object.assign({}, entry.location, {
                physicalLocation: Object.assign({}, pl, {
                  artifactLocation: normalizeArtifactLocation(pl.artifactLocation.uri)
                })
              })
            });
          })
        });
      })
    });
  });
}

const psalm = readJson('/tmp/psalm.sarif');
if (psalm && Array.isArray(psalm.runs)) {
  const ruleById = {};
  const helpUris = {};
  const results = [];
  psalm.runs.forEach(function (run) {
    const driverRules = (run.tool && run.tool.driver && Array.isArray(run.tool.driver.rules))
      ? run.tool.driver.rules : [];
    driverRules.forEach(function (rule) {
      if (rule && rule.id) ruleById[rule.id] = rule;
    });
    (run.results || []).forEach(function (r) {
      if (Array.isArray(r.suppressions) && r.suppressions.length > 0) return;
      const ruleMeta = ruleById[r.ruleId] || {};
      const ruleName = ruleMeta.name || String(r.ruleId || 'PsalmSecurity');
      const tags = (ruleMeta.properties && Array.isArray(ruleMeta.properties.tags))
        ? ruleMeta.properties.tags : [];
      // Psalm 7 runs combined analysis by default; keep only security/taint issues
      // so type-level findings do not duplicate PHPStan or fail without vendor/.
      if (tags.indexOf('security') === -1 && ruleName.indexOf('Tainted') !== 0) return;
      if (ruleMeta.helpUri) helpUris[ruleName] = ruleMeta.helpUri;
      const loc = r.locations && r.locations[0] && r.locations[0].physicalLocation;
      const uri = (loc && loc.artifactLocation && loc.artifactLocation.uri) || 'unknown';
      const line = loc && loc.region && loc.region.startLine;
      const level = (r.level === 'warning' || r.level === 'note') ? r.level : 'error';
      let msg = (r.message && r.message.text) || ruleName;
      const flows = normalizeCodeFlows(r.codeFlows);
      const flowLocs = flows && flows[0] && flows[0].threadFlows &&
        flows[0].threadFlows[0] && flows[0].threadFlows[0].locations;
      if (Array.isArray(flowLocs) && flowLocs.length > 0) {
        const srcLoc = flowLocs[0] && flowLocs[0].location && flowLocs[0].location.physicalLocation;
        const srcUri = srcLoc && srcLoc.artifactLocation && srcLoc.artifactLocation.uri;
        const srcLine = srcLoc && srcLoc.region && srcLoc.region.startLine;
        const sinkUri = relativize(uri);
        const sinkLine = Math.max(1, parseInt(line, 10) || 1);
        if (srcUri && srcLine && (srcUri !== sinkUri || srcLine !== sinkLine)) {
          msg += ' (source: ' + srcUri + ':' + srcLine + ')';
        }
      }
      const res = makeResult(ruleName, level, msg, uri, line);
      if (flows) res.codeFlows = flows;
      results.push(res);
    });
  });
  runs.push(makeRun('Psalm', 'https://github.com/vimeo/psalm/releases', results, function (id) {
    return helpUris[id] || 'https://psalm.dev/docs/running_psalm/issues/' + id + '/';
  }));
  tally('Psalm', results);
}

addFingerprints(runs, WORKSPACE);

const sarif = {
  $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
  version: '2.1.0',
  runs: runs
};

fs.writeFileSync('/tmp/results.sarif', JSON.stringify(sarif, null, 2));
fs.writeFileSync('/tmp/counts.json', JSON.stringify(counts, null, 2));

console.log('sarif.js: wrote /tmp/results.sarif (' + runs.length + ' run(s), ' +
  counts.total + ' finding(s): ' + counts.errors + ' error, ' +
  counts.warnings + ' warning, ' + counts.notes + ' note)');

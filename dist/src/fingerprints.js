"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.hashLines = hashLines;
exports.addFingerprints = addFingerprints;
// Port of hash() in github/codeql-action src/fingerprints.ts using BigInt.
// Output must stay byte-identical to upstream's primaryLocationLineHash.
const node_fs_1 = __importDefault(require("node:fs"));
const node_path_1 = __importDefault(require("node:path"));
const TAB = 9;
const SPACE = 32;
const LF = 10;
const CR = 13;
const EOF = 65535;
const BLOCK_SIZE = 100;
const MOD = 37n;
const FIRST_MOD = BigInt.asIntN(64, MOD ** BigInt(BLOCK_SIZE));
function hashLines(text, callback) {
    const window = new Array(BLOCK_SIZE).fill(0);
    const lineNumbers = new Array(BLOCK_SIZE).fill(-1);
    const hashCounts = {};
    let hashRaw = 0n;
    let index = 0;
    let lineNumber = 0;
    let lineStart = true;
    let prevCR = false;
    function outputHash() {
        const value = BigInt.asUintN(64, hashRaw).toString(16);
        hashCounts[value] = (hashCounts[value] || 0) + 1;
        callback(lineNumbers[index], value + ':' + hashCounts[value]);
        lineNumbers[index] = -1;
    }
    function updateHash(current) {
        const begin = window[index];
        window[index] = current;
        hashRaw = BigInt.asIntN(64, MOD * hashRaw + BigInt(current) - FIRST_MOD * BigInt(begin));
        index = (index + 1) % BLOCK_SIZE;
    }
    function processCharacter(current) {
        if (current === SPACE || current === TAB || (prevCR && current === LF)) {
            prevCR = false;
            return;
        }
        if (current === CR) {
            current = LF;
            prevCR = true;
        }
        else {
            prevCR = false;
        }
        if (lineNumbers[index] !== -1)
            outputHash();
        if (lineStart) {
            lineStart = false;
            lineNumber++;
            lineNumbers[index] = lineNumber;
        }
        if (current === LF)
            lineStart = true;
        updateHash(current);
    }
    for (let i = 0; i < text.length; i++)
        processCharacter(text.charCodeAt(i));
    processCharacter(EOF);
    for (let i = 0; i < BLOCK_SIZE; i++) {
        if (lineNumbers[index] !== -1)
            outputHash();
        updateHash(0);
    }
}
function addFingerprints(runs, root) {
    const byFile = {};
    for (const run of runs) {
        for (const result of run.results) {
            const loc = result.locations?.[0]?.physicalLocation;
            if (!loc?.artifactLocation?.uri)
                continue;
            const file = node_path_1.default.join(root, loc.artifactLocation.uri);
            (byFile[file] = byFile[file] || []).push({ result, line: loc.region?.startLine ?? 1 });
        }
    }
    for (const file of Object.keys(byFile)) {
        let text;
        try {
            if (!node_fs_1.default.statSync(file).isFile())
                continue;
            text = node_fs_1.default.readFileSync(file, 'utf8');
        }
        catch {
            continue;
        }
        hashLines(text, (lineNumber, hash) => {
            for (const entry of byFile[file]) {
                if (entry.line === lineNumber) {
                    entry.result.partialFingerprints = { primaryLocationLineHash: hash };
                }
            }
        });
    }
}

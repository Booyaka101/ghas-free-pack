// Port of hash() in github/codeql-action src/fingerprints.ts using BigInt.
// Output must stay byte-identical to upstream's primaryLocationLineHash.
import fs from 'node:fs';
import path from 'node:path';
import type { SarifResult, SarifRun } from './types';

const TAB = 9;
const SPACE = 32;
const LF = 10;
const CR = 13;
const EOF = 65535;
const BLOCK_SIZE = 100;
const MOD = 37n;
const FIRST_MOD = BigInt.asIntN(64, MOD ** BigInt(BLOCK_SIZE));

export function hashLines(text: string, callback: (lineNumber: number, hash: string) => void): void {
  const window = new Array<number>(BLOCK_SIZE).fill(0);
  const lineNumbers = new Array<number>(BLOCK_SIZE).fill(-1);
  const hashCounts: Record<string, number> = {};
  let hashRaw = 0n;
  let index = 0;
  let lineNumber = 0;
  let lineStart = true;
  let prevCR = false;

  function outputHash(): void {
    const value = BigInt.asUintN(64, hashRaw).toString(16);
    hashCounts[value] = (hashCounts[value] || 0) + 1;
    callback(lineNumbers[index], value + ':' + hashCounts[value]);
    lineNumbers[index] = -1;
  }

  function updateHash(current: number): void {
    const begin = window[index];
    window[index] = current;
    hashRaw = BigInt.asIntN(64, MOD * hashRaw + BigInt(current) - FIRST_MOD * BigInt(begin));
    index = (index + 1) % BLOCK_SIZE;
  }

  function processCharacter(current: number): void {
    if (current === SPACE || current === TAB || (prevCR && current === LF)) {
      prevCR = false;
      return;
    }
    if (current === CR) {
      current = LF;
      prevCR = true;
    } else {
      prevCR = false;
    }
    if (lineNumbers[index] !== -1) outputHash();
    if (lineStart) {
      lineStart = false;
      lineNumber++;
      lineNumbers[index] = lineNumber;
    }
    if (current === LF) lineStart = true;
    updateHash(current);
  }

  for (let i = 0; i < text.length; i++) processCharacter(text.charCodeAt(i));
  processCharacter(EOF);
  for (let i = 0; i < BLOCK_SIZE; i++) {
    if (lineNumbers[index] !== -1) outputHash();
    updateHash(0);
  }
}

export function addFingerprints(runs: SarifRun[], root: string): void {
  const byFile: Record<string, Array<{ result: SarifResult; line: number }>> = {};
  for (const run of runs) {
    for (const result of run.results) {
      const loc = result.locations?.[0]?.physicalLocation;
      if (!loc?.artifactLocation?.uri) continue;
      const file = path.join(root, loc.artifactLocation.uri);
      (byFile[file] = byFile[file] || []).push({ result, line: loc.region?.startLine ?? 1 });
    }
  }
  for (const file of Object.keys(byFile)) {
    let text: string;
    try {
      if (!fs.statSync(file).isFile()) continue;
      text = fs.readFileSync(file, 'utf8');
    } catch {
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

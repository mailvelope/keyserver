/**
 * Copyright (C) 2026 Mailvelope GmbH
 * Licensed under the GNU Affero General Public License version 3
 */

// Prints the unit test line coverage of the lines a branch adds or changes in src/.
// Reads coverage/coverage-final.json, so run `npm run test:coverage` first.
// usage: node test/changed-coverage.js [<base>]   (default origin/dev)

'use strict';

const {execFileSync} = require('child_process');
const {readFileSync} = require('fs');
const path = require('path');

const DIRS = ['src/'];

const git = (...args) => execFileSync('git', args, {encoding: 'utf8'}).trim();

function changedLines(base) {
  const mergeBase = git('merge-base', base, 'HEAD');
  // the working tree with untracked files, which is what the coverage report measured
  const diff = git('diff', '--unified=0', '--no-color', mergeBase, '--', ...DIRS);
  const files = new Map();
  let lines;
  for (const line of diff.split('\n')) {
    if (line.startsWith('+++ ')) {
      lines = line === '+++ /dev/null' ? null : new Set();
      if (lines) {
        files.set(line.slice('+++ b/'.length), lines);
      }
    } else if (lines && line.startsWith('@@ ')) {
      const [, start, count = '1'] = line.match(/^@@ -\S+ \+(\d+)(?:,(\d+))? @@/);
      for (let i = 0; i < Number(count); i++) {
        lines.add(Number(start) + i);
      }
    }
  }
  for (const file of git('ls-files', '--others', '--exclude-standard', '--', ...DIRS).split('\n').filter(Boolean)) {
    const count = readFileSync(file, 'utf8').split('\n').length;
    files.set(file, new Set(Array.from({length: count}, (_, i) => i + 1)));
  }
  return files;
}

// c8 reports every source line as a statement, comments and blank lines included
const isCode = text => !/^\s*(\/\/|\/\*|\*|$)/.test(text);

// same rule as Istanbul's line coverage: a line counts with the highest hit count
// of the statements starting on it
function lineHits({statementMap, s}) {
  const hits = new Map();
  for (const [id, {start}] of Object.entries(statementMap)) {
    hits.set(start.line, Math.max(hits.get(start.line) ?? 0, s[id]));
  }
  return hits;
}

function ranges(numbers) {
  const result = [];
  for (const n of numbers) {
    const last = result.at(-1);
    if (last && n === last[1] + 1) {
      last[1] = n;
    } else {
      result.push([n, n]);
    }
  }
  return result.map(([from, to]) => (from === to ? `${from}` : `${from}-${to}`)).join(', ');
}

const base = process.argv[2] ?? 'origin/dev';
const root = git('rev-parse', '--show-toplevel');
const coverage = JSON.parse(readFileSync(path.join(root, 'coverage/coverage-final.json'), 'utf8'));
let covered = 0;
let measured = 0;
for (const [file, lines] of changedLines(base)) {
  const fileCoverage = coverage[path.join(root, file)];
  if (!fileCoverage) {
    console.log(`${file}: not measured`);
    continue;
  }
  const hits = lineHits(fileCoverage);
  const source = readFileSync(path.join(root, file), 'utf8').split('\n');
  const relevant = [...lines].filter(line => hits.has(line) && isCode(source[line - 1])).sort((a, b) => a - b);
  if (!relevant.length) {
    continue;
  }
  const missed = relevant.filter(line => hits.get(line) === 0);
  covered += relevant.length - missed.length;
  measured += relevant.length;
  const detail = missed.length ? `, not covered: line${missed.length > 1 ? 's' : ''} ${ranges(missed)}` : '';
  console.log(`${file}: ${relevant.length - missed.length}/${relevant.length}${detail}`);
}
if (measured) {
  console.log(`Changed lines covered: ${covered}/${measured} (${Math.round(covered / measured * 100)} %)`);
} else {
  console.log(`No executable changed lines in ${DIRS.join(', ')}`);
}

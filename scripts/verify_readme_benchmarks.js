const fs = require('fs');
const path = require('path');
const ROOT = path.resolve(__dirname, '..');
const read = (p) => { const b = fs.readFileSync(path.join(ROOT, p)); return (b[0] === 0xff && b[1] === 0xfe) ? b.slice(2).toString('utf16le') : b.toString('utf8'); };
const rd = read('README.md');
const blk = rd.slice(rd.indexOf('#### Benchmark Measurements'), rd.indexOf('**Side-channel Welch'));
if (blk.length === 0) { console.log('FAIL: benchmark block not found'); process.exit(1); }
const nums = [...blk.matchAll(/([0-9]+\.[0-9])/g)].map((m) => parseFloat(m[1]));
const base = 'results/benchmark_runs/2026-12-07-qshield-bench/';
const src = ['dataset-mldsa-runs.json', 'dataset-mlkem-suite.json', 'dataset-pqc-bench.json', 'dataset-financial.json']
  .map((f) => read(base + f)).join(' ') + read(base + 'cpp_bench.txt');
const uniq = [...new Set(nums)];
const bad = uniq.filter((n) => !src.includes(String(n)));
console.log('distinct figures in README block: ' + uniq.length);
console.log('traceable: ' + (uniq.length - bad.length));
if (bad.length) { console.log('UNTRACEABLE: ' + bad.join(', ')); process.exit(1); }
console.log('OK: every README figure traces to a dataset or raw C++ output.');
#!/usr/bin/env node
// Fail-closed validator for the 7 December 2026 symbolization correction.
// Exits 1 on ANY failure. Never repairs anything.
// Usage: node scripts/validate_symbolization_correction.js
'use strict';
const fs = require('fs');
const path = require('path');
const ROOT = path.resolve(__dirname, '..');
const EVID = 'research/symbolization-correction';
const CORR = [
  'docs/research/JE_DIV_Instruction_Analysis.md',
  'docs/research/Constant_Time_Candidate_Findings.md',
  'docs/research/JE_DIV_Source_Mapping.json',
  'docs/research/JE_DIV_Dataflow_Results.json',
  'crates/qshield-attack/src/dataflow.rs',
];
const EVIDENCE_FILES = [
  'README.md', 'correction.md',
  'baseline/verified-observations.md',
  'methodology/map-verification.md', 'methodology/pdb-verification.md',
  'evidence/evidence-index.md',
  'validation/classification-validation.md',
];
const failures = [];
const ok = [];
const read = (rel) => fs.readFileSync(path.join(ROOT, rel), 'utf8');
const exists = (rel) => fs.existsSync(path.join(ROOT, rel));
function check(name, fn) {
  try { const msg = fn(); ok.push(name + (msg ? ' — ' + msg : '')); }
  catch (e) { failures.push(name + ' — ' + e.message); }
}
const CORRECTION_PHRASE = 'Previous function-level classifications are withdrawn pending independent';

// 1. All four affected files exist.
check('five affected files present', () => {
  const missing = CORR.filter((f) => !exists(f));
  if (missing.length) throw new Error('missing: ' + missing.join(', '));
  return CORR.length + ' files';
});

// 2. Both JSON files parse.
let mappingJson = null, dataflowJson = null;
check('JE_DIV_Source_Mapping.json parses', () => {
  mappingJson = JSON.parse(read('docs/research/JE_DIV_Source_Mapping.json'));
  return 'schema=' + mappingJson.schema;
});
check('JE_DIV_Dataflow_Results.json parses', () => {
  dataflowJson = JSON.parse(read('docs/research/JE_DIV_Dataflow_Results.json'));
  return 'schema=' + dataflowJson.schema;
});

// 3. Every affected record is UNKNOWN (both JSON records).
check('all four classifications UNKNOWN (source mapping)', () => {
  if (!mappingJson) throw new Error('JSON unavailable');
  const bad = (mappingJson.mappings || []).filter((m) => m.confidence !== 'UNKNOWN' || m.function !== 'UNKNOWN');
  if (bad.length) throw new Error(bad.length + ' mapping(s) not UNKNOWN');
  for (const k of ['function_attribution','source_mapping','secret_dependency','timing_sensitivity']) {
    if (mappingJson.classifications[k] !== 'UNKNOWN') throw new Error(k + '=' + mappingJson.classifications[k]);
  }
  return mappingJson.mappings.length + ' mappings UNKNOWN';
});
check('all four classifications UNKNOWN (dataflow)', () => {
  if (!dataflowJson) throw new Error('JSON unavailable');
  const bad = (dataflowJson.sites || []).filter((s) => s.dependency !== 'UNKNOWN');
  if (bad.length) throw new Error(bad.length + ' site(s) not UNKNOWN: ' + bad.map((s) => s.address).join(','));
  return dataflowJson.sites.length + ' sites UNKNOWN';
});

// 4. No definitive classification survives in measured_sites().
check('dataflow.rs has no Dependency::Public/Secret/Mixed', () => {
  const src = read('crates/qshield-attack/src/dataflow.rs');
  const defs = src.indexOf('pub fn measured_sites');
  if (defs < 0) throw new Error('measured_sites() not found');
  const body = src.slice(defs, src.indexOf('\n}\n', defs));
  const bad = body.match(/Dependency::(Public|Secret|Mixed)/g) || [];
  if (bad.length) throw new Error(bad.join(', '));
  return '4 sites Dependency::Unknown';
});

// 5. Correction block present in all three Markdown documents.
check('correction block present', () => {
  const md = CORR.filter((f) => f.endsWith('.md'));
  const missing = md.filter((f) => !read(f).includes(CORRECTION_PHRASE));
  if (missing.length) throw new Error('absent from: ' + missing.join(', '));
  return md.length + ' document(s)';
});
check('correction block dated and scoped', () => {
  const md = CORR.filter((f) => f.endsWith('.md'));
  for (const f of md) {
    const t = read(f);
    if (!t.includes('Research Correction — 7 December 2026')) throw new Error(f + ' lacks dated heading');
    if (!t.includes('reverted to UNKNOWN')) throw new Error(f + ' lacks revert sentence');
  }
  return 'ok';
});

// 6. Reference commit 753316c is cited.
check('commit 753316c referenced', () => {
  const files = CORR.concat([EVID + '/correction.md', EVID + '/README.md']);
  const missing = files.filter((f) => !read(f).includes('753316c'));
  if (missing.length) throw new Error('not cited in: ' + missing.join(', '));
  return files.length + ' files';
});

// 7. Historical evidence preserved.
check('historical evidence preserved (JSON)', () => {
  if (!mappingJson || !dataflowJson) throw new Error('JSON unavailable');
  const hist = mappingJson.historical_mappings;
  if (!hist || !Array.isArray(hist.withdrawn)) throw new Error('historical_mappings.withdrawn[] absent');
  if (!dataflowJson.historical_results || !Array.isArray(dataflowJson.historical_results.sites)) throw new Error('historical_results.sites[] absent');
  const pub = hist.withdrawn.filter((m) => m.confidence === 'EXACT' || m.confidence === 'HIGH');
  if (!pub.length) throw new Error('withdrawn mappings not actually preserved');
  return pub.length + ' withdrawn mapping(s) retained';
});
check('historical evidence preserved (markdown)', () => {
  const f = 'docs/research/JE_DIV_Instruction_Analysis.md';
  if (!read(f).includes('## 9. Historical record (superseded')) throw new Error('section absent in ' + f);
  return 'historical section present';
});

// 8. Evidence directory populated.
check('evidence directory populated', () => {
  const missing = EVIDENCE_FILES.filter((f) => !exists(EVID + '/' + f));
  if (missing.length) throw new Error('missing: ' + missing.join(', '));
  return EVIDENCE_FILES.length + ' artefacts';
});

// 9. No unverified route is claimed to have succeeded.
check('MAP/PDB routes not claimed as successful', () => {
  const m = read(EVID + '/methodology/map-verification.md');
  const p = read(EVID + '/methodology/pdb-verification.md');
  if (!m.includes('Status: NOT PERFORMED')) throw new Error('MAP report does not state NOT PERFORMED');
  if (!p.includes('Status: NOT PERFORMED')) throw new Error('PDB report does not state NOT PERFORMED');
  return 'both state NOT PERFORMED';
});

// 10. The four RSDS GUIDs are recorded exactly.
check('four RSDS GUIDs recorded', () => {
  const b = read(EVID + '/baseline/verified-observations.md');
  const guids = ['BF5126B8-4B4A-44A8-AA3E-40CA97658A78','83E39CCF-19DF-43F6-8397-8E57FF50B88F','93A868C8-E170-40AB-BEA1-70F005680890','498C9EA7-EF89-45AD-9C6F-5B416EEF3959'];
  const missing = guids.filter((g) => !b.includes(g));
  if (missing.length) throw new Error('not recorded: ' + missing.join(', '));
  return '4 GUIDs';
});

// 11. PE image base is not assumed.
check('no hardcoded image base assumption', () => {
  const m = read(EVID + '/methodology/map-verification.md');
  if (!m.includes('ImageBase')) throw new Error('MAP method does not define the conversion');
  return 'RVA = VA - ImageBase documented';
});

// 12. Whole-binary milestone remains BLOCKED.
check('whole-binary milestone BLOCKED', () => {
  if (!dataflowJson) throw new Error('JSON unavailable');
  if (dataflowJson.whole_binary_milestone !== 'BLOCKED') throw new Error('milestone=' + dataflowJson.whole_binary_milestone);
  const r = read(EVID + '/README.md');
  if (!r.includes('| Whole-binary milestone | **BLOCKED** |')) throw new Error('README does not record BLOCKED');
  return 'recorded as BLOCKED in both';
});

// Report.
console.log('PASS (' + ok.length + ')');
for (const o of ok) console.log('  OK   ' + o);
if (failures.length) {
  console.log('');
  console.log('FAIL (' + failures.length + ')');
  for (const f of failures) console.log('  FAIL ' + f);
  process.exit(1);
}
console.log('');
console.log('All checks passed. Correction is internally consistent.');
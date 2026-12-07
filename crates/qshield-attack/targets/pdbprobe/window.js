// Extract disassembly windows around target addresses.
const fs = require('node:fs');
const [listingPath, ...targets] = process.argv.slice(2);
const lines = fs.readFileSync(listingPath, 'utf8').split(/\r?\n/);
const addrRe = /^\s+([0-9A-F]{16}):/;
const parsed = [];
for (const l of lines) {
  const m = l.match(addrRe);
  if (m) parsed.push({ addr: BigInt('0x' + m[1]), text: l.trim() });
}
const window = 22;
for (const t of targets) {
  const target = BigInt(t.startsWith('0x') ? t : '0x' + t);
  const i = parsed.findIndex(p => p.addr >= target);
  if (i < 0) { console.log(JSON.stringify({ target: t, status: 'NOT_IN_LISTING' })); continue; }
  const here = parsed.slice(Math.max(0, i - window), i + 1);
  let cond = null;
  for (let k = here.length - 1; k >= 0; k--) {
    if (/\s(cmp|test)\s/i.test(here[k].text)) { cond = here[k]; break; }
  }
  console.log(JSON.stringify({
    target: '0x' + target.toString(16).toUpperCase(),
    matched: parsed[i].text,
    precedingCondition: cond ? cond.text : null,
    precedingConditionAddr: cond ? '0x' + cond.addr.toString(16).toUpperCase() : null,
    context: here.map(h => h.text)
  }));
}
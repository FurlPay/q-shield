// Wide backward data-flow window: which registers feed the DIV operands.
const fs = require('node:fs');
const [listingPath, ...targets] = process.argv.slice(2);
const lines = fs.readFileSync(listingPath, 'utf8').split(/\r?\n/);
const parsed = [];
for (const l of lines) {
  const m = l.match(/^\s+([0-9A-F]{16}):/);
  if (m) parsed.push({ addr: BigInt('0x' + m[1]), text: l.trim() });
}
for (const t of targets) {
  const target = BigInt('0x' + t);
  const i = parsed.findIndex(p => p.addr >= target);
  // Walk back to the previous RET/POP rbp = function entry.
  let j = i;
  while (j > 0 && !/\sret\b/i.test(parsed[j - 1].text)) j--;
  const fn = parsed.slice(j, i + 2);
  console.log(JSON.stringify({ target: '0x' + target.toString(16).toUpperCase(), entry: '0x' + parsed[j].addr.toString(16).toUpperCase(), insns: fn.map(f => f.text) }));
}
const fs = require('node:fs');
const b = fs.readFileSync(process.argv[2]);
const u32 = (o) => (o + 4 <= b.length ? b.readUInt32LE(o) : -1);
const BLOCK = u32(32);
const out = { blockSize: BLOCK, bytes: b.length };
// Dump every plausible stream-table candidate with its stream-3 head.
const cands = [];
for (let o = 0; o + 200 < b.length; o += 4) {
  const n = u32(o);
  if (n < 10 || n > 40) continue;
  const sz3 = u32(o + 4 + 12);
  const p3 = u32(o + 4 + n * 4 + 12);
  if (!(sz3 > 0 && sz3 < 50_000_000 && p3 > 0 && p3 * BLOCK + 16 < b.length)) continue;
  cands.push({ o, n, sz3, p3, head: [u32(p3 * BLOCK), b.readUInt16LE(p3 * BLOCK + 4), u32(p3 * BLOCK + 8)] });
}
out.candidates = cands.slice(0, 8);
console.log(JSON.stringify(out));
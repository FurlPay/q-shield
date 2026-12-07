// Full MSF read: directory -> string table + DBI -> symbols -> module -> function.
const fs = require('node:fs');
const [pdbPath, ...targets] = process.argv.slice(2);
const b = fs.readFileSync(pdbPath);
const u32 = (o) => b.readUInt32LE(o);
const BLOCK = u32(32);
// Locate the real stream table: nStreams plausible, all block pointers in range.
let table = -1;
for (let o = 4096; o + 64 < b.length && table < 0; o += 4) {
  const n = u32(o);
  if (n < 10 || n > 40) continue;
  let ok = true, nb = 0;
  for (let i = 0; i < n; i++) {
    const sz = u32(o + 4 + i * 4);
    const cnt = Math.ceil(sz / BLOCK);
    for (let k = 0; k < cnt; k++) {
      const blk = u32(o + 4 + n * 4 + (nb + k) * 4);
      if (blk * BLOCK >= b.length) { ok = false; break; }
    }
    if (!ok) break;
    nb += cnt;
  }
  if (ok && nb > 0) {
    // DBI stream starts with version (u32) then signature 0xFFFF then age 1.
    const ptr3 = u32(o + 4 + n * 4 + 3 * 4);
    const ver = u32(ptr3 * BLOCK);
    const sg = b.readUInt16LE(ptr3 * BLOCK + 4);
    const age = u32(ptr3 * BLOCK + 8);
    if (ver >= 19990903 && ver <= 20999999 && sg === 0xFFFF && age === 1) table = o;
  }
}
if (table < 0) { console.log(JSON.stringify({ error: 'stream table not found' })); process.exit(1); }
const n = u32(table);
const sizes = [], ptrs = [];
for (let i = 0; i < n; i++) sizes.push(u32(table + 4 + i * 4));
const base = table + 4 + n * 4;
for (let i = 0; i < n; i++) ptrs.push(u32(base + i * 4));
function read(i) {
  const size = sizes[i]; if (!size) return Buffer.alloc(0);
  const out = Buffer.alloc(size); let done = 0;
  let p = ptrs[i];
  while (done < size) {
    const blk = u32(p);
    const len = Math.min(BLOCK, size - done);
    b.copy(out, done, blk * BLOCK, blk * BLOCK + len);
    done += len; p += 4;
  }
  return out;
}
const dbi = read(3);
const hdr = dbi.readInt32LE(20);
const symRecIdx = dbi.readUInt16LE(hdr + 20);
const modInfoSize = dbi.readInt32LE(hdr + 24);
const modInfoOff = dbi.readInt32LE(hdr + 32);
const symBytes = read(symRecIdx);
const modCount = modInfoSize / 64;
const out = { table, nStreams: n, dbiSize: sizes[3], symRecIdx, symBytes: symBytes.length, modCount };
console.log(JSON.stringify(out));
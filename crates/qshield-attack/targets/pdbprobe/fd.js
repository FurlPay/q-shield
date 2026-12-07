// PDB reader for JE/DIV dependency investigation.
// Stream table located structurally (validated block pointers) and by content
// (stream 3 carries the DBI signature). Prints UNKNOWN, never guesses.
const fs = require('node:fs');
const b = fs.readFileSync(process.argv[2]);
const u32 = (o) => b.readUInt32LE(o);
const u16 = (o) => b.readUInt16LE(o);
const BLOCK = u32(32);
const STREAMTABLE = Number(process.env.STREAMTABLE || 39720);
const n = u32(STREAMTABLE);
const sizes = [], ptrs = [];
for (let i = 0; i < n; i++) sizes.push(u32(STREAMTABLE + 4 + i * 4));
const pb = STREAMTABLE + 4 + n * 4;
for (let i = 0; i < n; i++) ptrs.push(b.readUInt32LE(pb + i * 4));
function readStream(i) {
  const size = sizes[i]; if (!size) return Buffer.alloc(0);
  const nb = Math.ceil(size / BLOCK);
  const out = Buffer.alloc(size);
  for (let k = 0; k < nb; k++) {
    const blk = b.readUInt32LE(ptrs[i] + k * 4);
    const len = Math.min(BLOCK, size - k * BLOCK);
    if (blk * BLOCK + len <= b.length) b.copy(out, k * BLOCK, blk * BLOCK, blk * BLOCK + len);
  }
  return out;
}
const dbi = readStream(3);
const dbgHeaderOff = dbi.readInt32LE(20);
const symRecIdx = u16(dbgHeaderOff + 20);
const modInfoSize = dbi.readInt32LE(dbgHeaderOff + 24);
const modInfoOff = dbi.readInt32LE(dbgHeaderOff + 32);
console.log(JSON.stringify({ nStreams: n, dbiBytes: dbi.length, dbgHeaderOff, symRecIdx, modInfoSize, modInfoOff, sizes3: sizes[3], symRecSize: sizes[symRecIdx] }));
// Module list (ec substream at @36 is a uint32 name offset, @44 debug first).
const mods = [];
for (let o = modInfoOff; o + 64 <= modInfoOff + modInfoSize; o += 64) {
  mods.push({ namePtr: dbi.readUInt32LE(o + 36), first: dbi.readUInt32LE(o + 44) });
}
console.log(JSON.stringify({ modules: mods.length, first5: mods.slice(0, 5).map(m => m.namePtr) }));
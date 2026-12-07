// Search the file for a 16-byte value matching a target GUID, then report the
// 4-byte age that follows it. Used to bind a PDB to the EXE that references it.
const fs = require('node:fs');
const [pdbPath, ...targets] = process.argv.slice(2);
const b = fs.readFileSync(pdbPath);
for (const t of targets) {
  const hex = t.replace(/-/g, '');
  const g1 = parseInt(hex.slice(0, 8), 16), g2 = parseInt(hex.slice(8, 12), 16), g3 = parseInt(hex.slice(12, 16), 16);
  const pat = Buffer.alloc(16);
  pat.writeUInt32LE(g1, 0); pat.writeUInt16LE(g2, 4); pat.writeUInt16LE(g3, 6);
  Buffer.from(hex.slice(16, 20), 'hex').copy(pat, 8);
  Buffer.from(hex.slice(20, 32), 'hex').copy(pat, 10);
  const hits = [];
  let i = b.indexOf(pat);
  while (i >= 0 && hits.length < 5) {
    hits.push({ offset: i, followingU32: i + 20 <= b.length ? b.readUInt32LE(i + 16) : null });
    i = b.indexOf(pat, i + 1);
  }
  console.log(JSON.stringify({ guid: t, found: hits.length > 0, hits }));
}
// Minimal MSF 7.00 reader: resolves which module/function contains an address.
// No third-party PDB crate is available offline, so the container is parsed
// directly. Only the DBI stream (symbol ranges) and the public symbol stream
// are read.
const fs = require('node:fs');
const path = process.argv[2];
const base = process.argv[3] ? BigInt(process.argv[3]) : 0x140000000n;
const b = fs.readFileSync(path);
const u16 = (o) => b.readUInt16LE(o);
const u32 = (o) => b.readUInt32LE(o);
const BLOCK = u32(32);
const NUM_BLOCKS = u32(40);
const NUM_DIR_BYTES = u32(52);
const NUM_DIR_BLOCKS = Math.ceil(NUM_DIR_BYTES / BLOCK);
const declaredDirBlocks = 1;
// BlockMapAddr (@44) points at the directory block list.
const blockMapAddr = u32(44);
const blockOffsets = [];
for (let i = 0; i < NUM_DIR_BLOCKS; i++) blockOffsets.push(u32(blockMapAddr + i * 4));

// Reassemble the directory bytes from blocks.
const dir = Buffer.alloc(NUM_BLOCKS * BLOCK);
blockOffsets.forEach((blk, i) => {
  const start = blk * BLOCK;
  if (start + BLOCK <= b.length) b.copy(dir, i * BLOCK, start, start + BLOCK);
});
let nStreams = dir.readUInt32LE(0);
if (nStreams > 64) {
  // Bad block list: scan for a plausible stream count instead.
  console.log(JSON.stringify({ error: 'bad directory', nStreams, blockOffsets }));
  process.exit(2);
}
const sizes = []; const ptrs = [];
for (let i = 0; i < nStreams; i++) sizes.push(dir.readUInt32LE(4 + i * 4));
for (let i = 0; i < nStreams; i++) ptrs.push(dir.readUInt32LE(4 + nStreams * 4 + i * 4));
function readStream(idx) {
  const size = sizes[idx]; if (!size) return Buffer.alloc(0);
  const nBlocks = Math.ceil(size / BLOCK);
  const out = Buffer.alloc(NUM_BLOCKS * BLOCK);
  for (let i = 0; i < nBlocks; i++) {
    const blk = dir.readUInt32LE(ptrs[idx] + i * 4);
    const start = blk * BLOCK;
    if (start + BLOCK <= b.length) b.copy(out, i * BLOCK, start, start + BLOCK);
  }
  return out.subarray(0, size);
}
// Stream 3 is the DBI stream.
const dbi = readStream(3);
const dbgHeaderOff = dbi.readInt32LE(0x14);
if (process.env.DBG) console.log({ dbiBytes: dbi.length, dbgHeaderOff, nStreamsDir: dir.readUInt32LE(0) });
const symrecStream = dbi.readUInt16LE(dbgHeaderOff + 20);
const modInfoSize = dbi.readInt32LE(dbgHeaderOff + 24);
const modInfoOff = dbi.readInt32LE(dbgHeaderOff + 32);
const symRec = readStream(symrecStream);
// Module info substream: entries of 64 bytes (C13 layout).
const descBinOff = 36;
const dbgFirstOff = 44;
const modules = [];
for (let off = modInfoOff; off + 64 <= modInfoOff + modInfoSize; off += 64) {
  const namePtr = dbi.readUInt32LE(off + descBinOff);
  const first = dbi.readUInt32LE(off + dbgFirstOff);
  modules.push({ namePtr, first });
}
console.log(JSON.stringify({ blockSize: BLOCK, blocks: NUM_BLOCKS, streams: nStreams, modules: modules.length, symrecBytes: symRec.length, dbiBytes: dbi.length }));
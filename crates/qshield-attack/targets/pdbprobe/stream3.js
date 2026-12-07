const fs = require('node:fs');
const b = fs.readFileSync(process.argv[2]);
const u32 = (o) => b.readUInt32LE(o);
const BLOCK = 4096;
for (const off of [39720, 39744, 85968]) {
  const n = u32(off);
  const size3 = u32(off + 4 + 3 * 4);
  const ptr3 = u32(off + 4 + n * 4 + 3 * 4);
  const dbiFirst = b.subarray(ptr3 * BLOCK, ptr3 * BLOCK + 24);
  console.log(JSON.stringify({ off, n, size3, ptr3, first: [...dbiFirst].join(',') }));
}
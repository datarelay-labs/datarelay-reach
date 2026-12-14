// Copy the exact viewer HTTP record layout with a synthetic JPEG-sized payload.
const data = Buffer.alloc(256 * 1024, 0xaa);
const started = performance.now();
let checksum = 0;
for (let sequence = 1; sequence <= 20000; sequence++) {
  const record = Buffer.allocUnsafe(12 + data.length);
  record.writeUInt32BE(data.length, 0);
  record.writeUInt32BE(sequence, 4);
  record.writeUInt16BE(1920, 8);
  record.writeUInt16BE(1080, 10);
  data.copy(record, 12);
  checksum += record[12 + (sequence % data.length)];
}
console.log(`20000 frames of ${data.length} bytes, elapsed ${(performance.now() - started).toFixed(2)} ms, checksum ${checksum}`);

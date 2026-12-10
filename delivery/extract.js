import { open } from 'node:fs/promises';
import { FRAME_BYTES, inspectFrame } from '../capture/frame.js';

const READ_CHUNK = 1024;

/**
 * Read exact 40-byte frames at the given source offsets from a capture file.
 * Offsets must refer to complete frames; every result is CRC-checked and its
 * parsed record is returned alongside the raw bytes.
 */
export async function readFramesAt(filePath, offsets) {
  const unique = [...new Set(offsets)].sort((a, b) => a - b);
  const byOffset = new Map();
  const handle = await open(filePath, 'r');
  try {
    const stat = await handle.stat();
    for (let start = 0; start < unique.length; start += READ_CHUNK) {
      const batch = unique.slice(start, start + READ_CHUNK);
      for (const offset of batch) {
        const bytes = Buffer.alloc(FRAME_BYTES);
        let length = 0;
        while (length < FRAME_BYTES && offset + length < stat.size) {
          const read = await handle.read(bytes, length, FRAME_BYTES - length, offset + length);
          if (!read.bytesRead) break;
          length += read.bytesRead;
        }
        const raw = bytes.subarray(0, length);
        const parsed = length === FRAME_BYTES ? inspectFrame(raw) : { error: 'outside-complete-frame' };
        if (!parsed.record) {
          throw new Error(`selected source frame at offset ${offset} is not a verified frame: ${parsed.error}`);
        }
        byOffset.set(offset, { offset, bytes: Buffer.from(raw), record: parsed.record });
      }
    }
  } finally {
    await handle.close();
  }
  return offsets.map(offset => byOffset.get(offset));
}

/** Read an arbitrary byte region (used to preserve damaged-frame evidence). */
export async function readRegionAt(filePath, offset, length) {
  const handle = await open(filePath, 'r');
  try {
    const stat = await handle.stat();
    const wanted = Math.min(length, Math.max(0, stat.size - offset));
    const buffer = Buffer.alloc(wanted);
    let position = 0;
    while (position < wanted) {
      const read = await handle.read(buffer, position, wanted - position, offset + position);
      if (!read.bytesRead) break;
      position += read.bytesRead;
    }
    return buffer.subarray(0, position);
  } finally {
    await handle.close();
  }
}

/** Best-effort device number from a possibly CRC-invalid frame region. */
export function peekDeviceBytes(bytes) {
  if (!bytes || bytes.length < 16 || !bytes.subarray(0, 4).equals(Buffer.from('LUX1'))) {
    return null;
  }
  const device = bytes.readUInt32LE(12);
  return device !== 0 ? device : null;
}

import { mkdir, readFile, readdir, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { stableJson } from './format.js';

const LEDGER_DIR = 'deliveries';

export function ledgerPath(archiveRoot, packageId) {
  return join(archiveRoot, LEDGER_DIR, `${packageId}.json`);
}

/**
 * Sender-side delivery record inside the archive tree. It ties the package id
 * (hash of the package manifest), the archive receipt credential and the
 * confirmed scope digest together, so the sender can later produce the
 * matching basis for any handover question.
 */
export async function recordDelivery(archiveRoot, record) {
  const directory = join(archiveRoot, LEDGER_DIR);
  await mkdir(directory, { recursive: true });
  const entry = {
    format: 'delivery-ledger-entry/v1',
    recordedAt: record.recordedAt ?? new Date().toISOString(),
    packageId: record.packageId,
    packageDirectory: record.packageDirectory,
    sourceReceiptId: record.sourceReceiptId,
    scopeDigest: record.scopeDigest,
    sessionIds: record.sessionIds,
    frameCount: record.frameCount,
    gapCount: record.gapCount
  };
  await writeFile(ledgerPath(archiveRoot, record.packageId), stableJson(entry), { mode: 0o600 });
  return entry;
}

export async function listDeliveries(archiveRoot) {
  let names;
  try {
    names = await readdir(join(archiveRoot, LEDGER_DIR));
  } catch (error) {
    if (error.code === 'ENOENT') return [];
    throw error;
  }
  const entries = [];
  for (const name of names.sort()) {
    if (!/^[0-9a-f]{64}\.json$/.test(name)) continue;
    const raw = await readFile(join(archiveRoot, LEDGER_DIR, name));
    entries.push(JSON.parse(raw.toString('utf8')));
  }
  return entries.sort((a, b) => (a.recordedAt < b.recordedAt ? 1 : -1));
}

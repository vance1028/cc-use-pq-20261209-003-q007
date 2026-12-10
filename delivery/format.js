import { createHash } from 'node:crypto';
import { readdir } from 'node:fs/promises';
import { join, relative } from 'node:path';

export const PACKAGE_FORMAT = 'lux-evidence-package/v1';
export const SCOPE_FORMAT = 'authorized-scope/v1';
export const DELIVERY_REPORT_KIND = 'scoped-delivery-report/v1';
export const VERIFICATION_FORMAT = 'lux-evidence-package-verification/v1';

export const MANIFEST_NAME = 'manifest.json';
export const SCOPE_NAME = 'scope.json';
export const RECEIPT_PATH = 'basis/archive-receipt.json';
export const SYMBOLS_PATH = 'basis/symbols.json';
export const SCHEDULE_PATH = 'basis/schedule.json';
export const REPORT_PATH = 'report/delivery-report.json';
export const README_PATH = 'README.md';
export const FRAMES_DIR = 'frames';
export const GAPS_DIR = 'gaps';

export const SESSION_ID_PATTERN = /^[a-z0-9][a-z0-9-]{0,79}$/;
export const DIGEST_PATTERN = /^[0-9a-f]{64}$/;

export function sha256(buffer) {
  return createHash('sha256').update(buffer).digest('hex');
}

export function stableJson(value) {
  return Buffer.from(JSON.stringify(value, null, 2) + '\n', 'utf8');
}

export function isDigest(value) {
  return typeof value === 'string' && DIGEST_PATTERN.test(value);
}

export async function walkFiles(root) {
  const found = [];
  async function visit(directory) {
    const entries = await readdir(directory, { withFileTypes: true });
    for (const entry of entries) {
      const absolute = join(directory, entry.name);
      if (entry.isDirectory()) {
        await visit(absolute);
      } else if (entry.isFile()) {
        found.push(relative(root, absolute).split(/[\\/]/).join('/'));
      }
    }
  }
  await visit(root);
  return new Set(found.sort());
}

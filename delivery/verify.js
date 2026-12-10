import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { isDeepStrictEqual } from 'node:util';
import { inspectFrame, FRAME_BYTES } from '../capture/frame.js';
import { parseDocument } from '../screening/analyze.js';
import { readSchedule } from '../screening/schedule.js';
import {
  MANIFEST_NAME, PACKAGE_FORMAT, VERIFICATION_FORMAT, sha256, walkFiles, isDigest
} from './format.js';
import { readScopeDocument } from './scope.js';
import { reconcileSession, runPackageAnalysis } from './reconcile.js';

function failure(code, message, details = {}) {
  return { code, severity: 'error', message, ...details };
}

/**
 * Verify a delivered package using only the package directory. The caller may
 * supply the anchor values confirmed through the duty handover channel
 * (archive receipt id, scope digest, package id); without them the package is
 * still checked for internal integrity, provenance and recomputation.
 *
 * Content problems are returned as checks with `verified: false`; only
 * unusable package directories throw.
 */
export async function verifyPackage(packageDir, options = {}) {
  const dir = join(packageDir);
  const checks = [];
  const add = (...args) => checks.push(failure(...args));

  let manifestBytes;
  try {
    manifestBytes = await readFile(join(dir, MANIFEST_NAME));
  } catch (error) {
    if (error.code === 'ENOENT') {
      return {
        format: VERIFICATION_FORMAT, packageDir: dir, packageId: null, verified: false,
        checkedAt: options.now ?? new Date().toISOString(),
        anchors: null, checks: [failure('manifest-missing', 'package has no manifest.json')],
        expectations: null, integrity: null, scope: null, recomputation: null, sessions: [], statement: null
      };
    }
    throw error;
  }

  const packageId = sha256(manifestBytes);
  let manifest;
  try {
    manifest = JSON.parse(manifestBytes.toString('utf8'));
  } catch (error) {
    return {
      format: VERIFICATION_FORMAT, packageDir: dir, packageId, verified: false,
      checkedAt: options.now ?? new Date().toISOString(), anchors: null,
      checks: [failure('manifest-invalid', `manifest is not valid JSON: ${error.message}`)],
      expectations: null, integrity: null, scope: null, recomputation: null, sessions: [], statement: null
    };
  }
  if (manifest.format !== PACKAGE_FORMAT) {
    add('manifest-format', `unsupported package format: ${String(manifest.format)}`);
  }

  const actualFiles = await walkFiles(dir);
  const expectedPaths = new Set([MANIFEST_NAME]);
  for (const artifact of manifest.artifacts ?? []) expectedPaths.add(artifact.path);
  for (const frame of manifest.frames ?? []) expectedPaths.add(frame.path);
  for (const gap of manifest.gaps ?? []) expectedPaths.add(gap.path);

  for (const path of actualFiles) {
    if (!expectedPaths.has(path)) add('unexpected-file', `file is not listed in the manifest: ${path}`, { path });
  }
  for (const path of expectedPaths) {
    if (!actualFiles.has(path)) add('missing-file', `manifest lists a file that is absent: ${path}`, { path });
  }

  const readArtifact = async entry => {
    const buffer = await readFile(join(dir, entry.path)).catch(() => null);
    if (!buffer) return null;
    if (entry.bytes !== undefined && buffer.length !== entry.bytes) {
      add('artifact-size-mismatch', `${entry.path}: size ${buffer.length} != ${entry.bytes}`, { path: entry.path });
    }
    if (sha256(buffer) !== entry.sha256) {
      add('artifact-hash-mismatch', `${entry.path}: SHA-256 does not match the manifest`, { path: entry.path });
    }
    return buffer;
  };

  const artifactBuffers = new Map();
  for (const artifact of manifest.artifacts ?? []) {
    artifactBuffers.set(artifact.path, await readArtifact(artifact));
  }

  // ---- Scope document and the trimmed plan --------------------------------
  const scopeBuffer = artifactBuffers.get(manifest.scope?.path) ??
    (await readFile(join(dir, manifest.scope?.path ?? 'scope.json')).catch(() => null));
  let scopeDocument = null;
  if (scopeBuffer) {
    const digest = sha256(scopeBuffer);
    if (manifest.scope?.digest && digest !== manifest.scope.digest) {
      add('scope-digest-mismatch', 'scope.json digest differs from the manifest commitment', {
        expected: manifest.scope.digest, actual: digest
      });
    }
    try {
      scopeDocument = readScopeDocument(scopeBuffer);
      if (!isDeepStrictEqual(scopeDocument.sessionIds, manifest.scope?.sessionIds)) {
        add('scope-ledger-mismatch', 'manifest scope session list differs from scope.json');
      }
    } catch (error) {
      add('scope-invalid', error.message);
    }
  } else {
    add('scope-missing', 'scope document could not be read');
  }

  const scheduleBuffer = artifactBuffers.get(manifest.basis?.schedule?.path);
  let scopedSchedule = null;
  if (scheduleBuffer) {
    if (manifest.basis?.schedule?.sha256 && sha256(scheduleBuffer) !== manifest.basis.schedule.sha256) {
      add('schedule-hash-mismatch', 'delivery schedule hash does not match manifest');
    }
    try {
      const document = parseDocument(scheduleBuffer, 'delivery schedule');
      if (document.version !== 1 || !Array.isArray(document.screenings)) {
        throw new Error('schedule must be version 1');
      }
      scopedSchedule = readSchedule(document);
      const scheduleIds = [...scopedSchedule.values()].flatMap(slots => slots.map(slot => slot.id)).sort();
      const scopeIds = [...(scopeDocument?.sessionIds ?? manifest.scope?.sessionIds ?? [])].sort();
      if (!isDeepStrictEqual(scheduleIds, scopeIds)) {
        add('scope-schedule-mismatch', 'the delivered schedule must contain exactly the granted sessions', {
          scopeIds, scheduleIds
        });
      }
      if (scopeDocument) {
        for (const assignment of scopeDocument.assignments) {
          const slots = scopedSchedule.get(assignment.device) ?? [];
          const slot = slots.find(candidate => candidate.id === assignment.id);
          if (!slot) {
            add('scope-assignment-mismatch', `granted session ${assignment.id} has no matching schedule slot`);
            continue;
          }
          for (const key of ['venue', 'opensMs', 'closesMs', 'pictureDueMs', 'assistDueMs', 'assistRequired']) {
            if (!isDeepStrictEqual(slot[key], assignment[key])) {
              add('scope-assignment-mismatch',
                `scope assignment for ${assignment.id}.${key} differs from the delivered schedule`, {
                  sessionId: assignment.id, key, scope: assignment[key], schedule: slot[key]
                });
            }
          }
        }
      }
    } catch (error) {
      add('schedule-invalid', `delivery schedule cannot be interpreted: ${error.message}`);
    }
  }

  const symbolsBuffer = artifactBuffers.get(manifest.basis?.symbols?.path);
  if (symbolsBuffer && manifest.basis?.symbols?.sha256 &&
      sha256(symbolsBuffer) !== manifest.basis.symbols.sha256) {
    add('symbols-hash-mismatch', 'symbols basis hash does not match manifest');
  }

  // ---- Archive receipt anchor (the sender's original credential) ----------
  const receiptBuffer = artifactBuffers.get(manifest.source?.receiptPath);
  let receipt = null;
  if (receiptBuffer) {
    if (manifest.source?.receiptSha256 && sha256(receiptBuffer) !== manifest.source.receiptSha256) {
      add('receipt-hash-mismatch', 'archive receipt bytes do not match the manifest');
    }
    if (manifest.source?.archiveReceiptId &&
        manifest.source.receiptSha256 !== manifest.source.archiveReceiptId) {
      add('receipt-id-anchor-mismatch', 'manifest receiptSha256 must equal the archive receipt id');
    }
    try {
      receipt = JSON.parse(receiptBuffer.toString('utf8'));
      if (receipt.version !== 1 || receipt.analysis !== 'projection-evidence/v1' ||
          !receipt.objects || Object.keys(receipt.objects).length !== 4) {
        add('receipt-invalid', 'embedded archive receipt has an unsupported shape');
      } else {
        if (manifest.source?.archiveReceiptId &&
            sha256(receiptBuffer) !== manifest.source.archiveReceiptId) {
          add('receipt-anchor-mismatch', 'embedded receipt digest is not the claimed archive receipt id');
        }
        if (!isDeepStrictEqual(receipt.objects, manifest.source?.objects)) {
          add('receipt-objects-mismatch', 'manifest source object descriptors differ from the archive receipt');
        }
        if (symbolsBuffer && receipt.objects?.symbols &&
            sha256(symbolsBuffer) !== receipt.objects.symbols.sha256) {
          add('symbols-basis-mismatch', 'package symbols are not the archived symbols basis');
        }
        if (scheduleBuffer && manifest.basis?.schedule?.sourceScheduleSha256 !==
            receipt.objects?.schedule?.sha256) {
          add('source-schedule-anchor-mismatch',
            'delivery schedule is not recorded as a pruned copy of the archived schedule');
        }
      }
    } catch (error) {
      add('receipt-invalid', `embedded receipt is not JSON: ${error.message}`);
    }
  }

  // ---- Frame ledger and physical provenance ------------------------------
  const frameBuffers = [];
  const packagedSourceOffsets = new Set();
  const scopeDevices = new Set((scopeDocument?.assignments ?? []).map(item => item.device));
  let framesChecked = 0;
  for (const frame of manifest.frames ?? []) {
    framesChecked++;
    const path = frame.path;
    if (path !== `${'frames'}/${frame.sourceOffset}.bin`) {
      add('frame-path-mismatch', `frame path ${path} is not frames/<sourceOffset>.bin`, { path });
    }
    const buffer = await readFile(join(dir, path)).catch(() => null);
    if (!buffer) {
      add('frame-missing', `frame file is absent: ${path}`, { path: frame.sourceOffset });
      continue;
    }
    if (buffer.length !== FRAME_BYTES || frame.bytes !== FRAME_BYTES) {
      add('frame-size-mismatch', `frame at source offset ${frame.sourceOffset} is not 40 bytes`);
    }
    if (sha256(buffer) !== frame.sha256) {
      add('frame-hash-mismatch', `frame at source offset ${frame.sourceOffset} was replaced or corrupted`, {
        sourceOffset: frame.sourceOffset
      });
    }
    const parsed = inspectFrame(buffer);
    if (!parsed.record) {
      add('frame-invalid', `frame at source offset ${frame.sourceOffset} fails ${parsed.error}`, {
        sourceOffset: frame.sourceOffset, error: parsed.error
      });
    } else {
      const ledgerRecord = { ...(frame.record ?? {}) };
      if (Number.isSafeInteger(ledgerRecord.offset) && ledgerRecord.offset !== frame.sourceOffset) {
        add('frame-offset-ledger-mismatch',
          `ledger record offset ${ledgerRecord.offset} != source offset ${frame.sourceOffset}`);
      }
      delete ledgerRecord.offset;
      if (!isDeepStrictEqual(parsed.record, ledgerRecord)) {
        add('frame-record-mismatch',
          `decoded record at source offset ${frame.sourceOffset} differs from the manifest ledger`);
      }
      if (scopeDevices.size && !scopeDevices.has(parsed.record.device)) {
        add('frame-device-out-of-scope',
          `frame at source offset ${frame.sourceOffset} belongs to device ${parsed.record.device}, which has no granted session`,
          { sourceOffset: frame.sourceOffset, device: parsed.record.device });
      }
    }
    if (frame.sourceCaptureSha256 !== manifest.source?.objects?.capture?.sha256) {
      add('frame-source-anchor-mismatch',
        `frame at source offset ${frame.sourceOffset} is not anchored to the archived capture digest`);
    }
    packagedSourceOffsets.add(frame.sourceOffset);
    frameBuffers.push(buffer);
  }

  // ---- Gap artifacts ------------------------------------------------------
  let gapsChecked = 0;
  const gapObservations = [];
  for (const gap of manifest.gaps ?? []) {
    gapsChecked++;
    const buffer = await readFile(join(dir, gap.path)).catch(() => null);
    if (!buffer) {
      add('gap-missing', `gap artifact is absent: ${gap.path}`);
      continue;
    }
    if (sha256(buffer) !== gap.sha256) add('gap-hash-mismatch', `gap artifact ${gap.path} was altered`);
    let observedError = null;
    if (buffer.length === 40 && buffer.subarray(0, 4).equals(Buffer.from('LUX1'))) {
      const parsed = inspectFrame(buffer);
      observedError = parsed.error ?? null;
      if (!parsed.record && gap.detectedError && parsed.error !== gap.detectedError) {
        add('gap-error-mismatch',
          `gap at ${gap.sourceOffset}: expected ${gap.detectedError}, observed ${parsed.error}`);
      }
    }
    gapObservations.push({ path: gap.path, sourceOffset: gap.sourceOffset, code: gap.code, observedError });
  }

  // ---- Delivered scoped report and independent recomputation --------------
  const reportBuffer = artifactBuffers.get(manifest.report?.path);
  let deliveryReport = null;
  if (reportBuffer) {
    try {
      deliveryReport = JSON.parse(reportBuffer.toString('utf8'));
      if (deliveryReport.kind !== 'scoped-delivery-report/v1') {
        add('report-kind-invalid', 'delivery report has an unsupported kind');
      }
      if (deliveryReport.sourceReceiptId !== manifest.source?.archiveReceiptId) {
        add('report-anchor-mismatch', 'delivery report source receipt differs from manifest');
      }
      if (deliveryReport.scopeDigest !== manifest.scope?.digest) {
        add('report-scope-mismatch', 'delivery report scope digest differs from manifest');
      }
      if (!isDeepStrictEqual(deliveryReport.scopeSessionIds ?? [], manifest.scope?.sessionIds ?? [])) {
        add('report-scope-list-mismatch', 'delivery report session list differs from scope');
      }
    } catch (error) {
      add('report-invalid', `delivery report is not JSON: ${error.message}`);
    }
  } else {
    add('report-missing', 'delivery report could not be read');
  }

  let recomputation = null;
  if (symbolsBuffer && scheduleBuffer && scopedSchedule) {
    try {
      const report = await runPackageAnalysis(frameBuffers, symbolsBuffer, scheduleBuffer);
      recomputation = {
        status: 'recomputed',
        bytes: report.capture.bytes,
        frames: report.capture.frames,
        issueCount: report.capture.issueCount,
        issues: report.capture.issues,
        totals: report.totals,
        unattached: report.unattached,
        screenings: report.screenings
      };
      if (report.unattached?.unplannedDevice > 0) {
        add('unplanned-device-events',
          `package recomputation assigns ${report.unattached.unplannedDevice} events to devices absent from the scoped schedule`);
      }
    } catch (error) {
      add('recomputation-error', `package frames cannot be replayed: ${error.message}`);
    }
  }

  const sessions = [];
  if (deliveryReport && recomputation?.status === 'recomputed') {
    for (const sessionId of manifest.scope?.sessionIds ?? []) {
      const archivedRow = deliveryReport.screenings?.find(row => row.id === sessionId);
      if (!archivedRow) {
        add('delivery-screening-missing', `delivery report lacks granted session ${sessionId}`);
        continue;
      }
      const verdict = reconcileSession({
        archived: archivedRow,
        recomputedReport: recomputation,
        packagedSourceOffsets,
        hasGapArtifacts: (manifest.gaps ?? []).length > 0
      });
      sessions.push(verdict);
      if (verdict.missingSourceOffsets.length) {
        add('cited-evidence-missing',
          `session ${sessionId} cites source positions absent from the package: ${verdict.missingSourceOffsets.join(',')}`);
      }
      const deliveredStatement = deliveryReport.statement?.sessions?.find(item => item.sessionId === sessionId);
      if (deliveredStatement) {
        for (const key of ['supportLevel', 'archivedDisposition', 'packageDisposition']) {
          if (deliveredStatement[key] !== verdict[key]) {
            add('statement-mismatch',
              `delivery statement for ${sessionId}.${key} claims ${String(deliveredStatement[key])} but independent verification yields ${String(verdict[key])}`,
              { sessionId, key, claimed: deliveredStatement[key], verified: verdict[key] });
          }
        }
      }
    }
  }

  // ---- Out-of-band handover anchors --------------------------------------
  const expectations = {
    receipt: options.expectReceipt ?? null,
    scope: options.expectScope ?? null,
    package: options.expectPackage ?? null,
    matched: { receipt: null, scope: null, package: null }
  };
  if (options.expectReceipt !== undefined) {
    if (!isDigest(options.expectReceipt)) add('anchor-format', '--expect-receipt must be a 64-hex SHA-256 id');
    else {
      expectations.matched.receipt = options.expectReceipt === manifest.source?.archiveReceiptId;
      if (!expectations.matched.receipt) add('anchor-receipt-mismatch',
        'handover-confirmed archive receipt id does not match the package source credential', {
          expected: options.expectReceipt, actual: manifest.source?.archiveReceiptId
        });
    }
  }
  if (options.expectScope !== undefined) {
    if (!isDigest(options.expectScope)) add('anchor-format', '--expect-scope must be a 64-hex SHA-256 digest');
    else {
      expectations.matched.scope = options.expectScope === manifest.scope?.digest;
      if (!expectations.matched.scope) add('anchor-scope-mismatch',
        'handover-confirmed authorized scope digest does not match the package scope', {
          expected: options.expectScope, actual: manifest.scope?.digest
        });
    }
  }
  if (options.expectPackage !== undefined) {
    if (!isDigest(options.expectPackage)) add('anchor-format', '--expect-package must be a 64-hex SHA-256 id');
    else {
      expectations.matched.package = options.expectPackage === packageId;
      if (!expectations.matched.package) add('anchor-package-mismatch',
        'handover-confirmed package id does not match the manifest bytes', {
          expected: options.expectPackage, actual: packageId
        });
    }
  }

  const verified = checks.length === 0;
  return {
    format: VERIFICATION_FORMAT,
    packageDir: dir,
    packageId,
    verified,
    checkedAt: options.now ?? new Date().toISOString(),
    anchors: {
      packageId,
      sourceReceiptId: manifest.source?.archiveReceiptId ?? null,
      scopeDigest: manifest.scope?.digest ?? null,
      sourceCaptureSha256: manifest.source?.objects?.capture?.sha256 ?? null,
      sourceScheduleSha256: manifest.basis?.schedule?.sourceScheduleSha256 ?? null
    },
    expectations,
    checks,
    integrity: {
      filesTotal: actualFiles.size,
      artifactsChecked: (manifest.artifacts ?? []).length,
      framesChecked,
      gapsChecked,
      gapObservations
    },
    scope: scopeDocument ? {
      sessionIds: scopeDocument.sessionIds,
      devices: [...scopeDevices].sort((a, b) => a - b),
      channel: scopeDocument.channel,
      reference: scopeDocument.reference
    } : null,
    recomputation: recomputation ? {
      status: recomputation.status,
      totals: recomputation.totals,
      unattached: recomputation.unattached,
      frames: recomputation.frames,
      issueCount: recomputation.issueCount,
      screenings: recomputation.screenings
    } : null,
    sessions,
    statement: deliveryReport?.statement ?? null
  };
}

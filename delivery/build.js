import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { open } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import { resolve, join } from 'node:path';
import { ObjectStore, CAPTURE_LIMIT } from '../archive/objects.js';
import { RECEIPT_LIMIT, replayCase } from '../archive/case.js';
import { JSON_LIMIT, parseDocument } from '../screening/analyze.js';
import { readSymbols } from '../reconstruct/symbols.js';
import { readSchedule } from '../screening/schedule.js';
import { decodeCapture } from '../capture/decoder.js';
import { reconstruct } from '../reconstruct/timeline.js';
import { FRAME_BYTES } from '../capture/frame.js';
import {
  PACKAGE_FORMAT, MANIFEST_NAME, SCOPE_NAME, RECEIPT_PATH, SYMBOLS_PATH, SCHEDULE_PATH,
  REPORT_PATH, README_PATH, FRAMES_DIR, GAPS_DIR, DELIVERY_REPORT_KIND,
  sha256, stableJson
} from './format.js';
import { readScopeRequest, buildScopeDocument, scopeDocumentBytes } from './scope.js';
import { selectEvidence } from './select.js';
import { readFramesAt, readRegionAt, peekDeviceBytes } from './extract.js';
import { runPackageAnalysis, reconcileSession } from './reconcile.js';
import { recordDelivery } from './ledger.js';
import { verifyPackage } from './verify.js';

const MAX_GAP_ARTIFACTS = 64;
const MAX_GAP_REGION = 64 * 1024;
const POLICY_RULES = [
  'core frames are the deterministic triage/citation closure of granted sessions',
  'run chains add non-action lifecycle/clock/mapping/heartbeat frames and granted cue samples only',
  'cue samples owned by non-granted sessions are excluded even on the same device',
  'gap artifacts preserve attributable decode/reconstruction defects and bounded neighbor context',
  'every frame keeps its source capture SHA-256 and decimal byte offset for provenance checks'
];

function readmeText(scopeDocument, handover) {
  return [
    '# 授权场次证据包（LUX1 projection evidence package）',
    '',
    `本包依据值守交接渠道确认的原档凭据 ${handover.sourceReceiptId} 与获准范围摘要 ${handover.scopeDigest} 生成。`,
    `获准场次：${scopeDocument.sessionIds.join('、')}。`,
    '',
    '## 接收方复验（无需原档案）',
    '',
    '在项目根目录运行：',
    '',
    '```sh',
    `node bin/projection.js verify-package --package <本包目录> \\`,
    `  --expect-receipt ${handover.sourceReceiptId} \\`,
    `  --expect-scope ${handover.scopeDigest} \\`,
    `  --expect-package <交接渠道确认的 packageId> \\`,
    '  --receipt-out verification-receipt.json',
    '```',
    '',
    '不带 `--expect-*` 时仍会完成包内完整性、帧 CRC、来源位置与重算核对，并输出待与交接渠道比对的锚点。',
    '',
    '## 目录',
    '',
    '- `manifest.json`：全部文件与帧的 SHA-256、来源偏移、记录台账和选择策略；manifest 字节的 SHA-256 即 packageId。',
    '- `scope.json`：本次获准场次及其计划要素（时间窗、截止时间、设备、地点）。',
    '- `basis/archive-receipt.json`：发件人原档的档案凭据（仅含对象摘要，不含其他场次数据）。',
    '- `basis/symbols.json`：与原档一致的地址/符号映射依据。',
    '- `basis/schedule.json`：仅含获准场次的裁剪场次计划。',
    '- `frames/<源偏移>.bin`：来自原采集的 40 字节原始帧，文件名即其在原采集内的十进制字节偏移。',
    '- `gaps/`：可归属到获准设备的损坏/缺口原始区域与诊断。',
    '- `report/delivery-report.json`：发件人基于原档的获准场次结论，以及包内证据支持程度声明。',
    '',
    '## 结论支持边界',
    '',
    '`supportLevel` 为 `full-reproduction` 表示仅用包内帧即可按同一流水线复现该场次结论；',
    '`observations-verified` 表示包内帧可复查具体动作、时钟与装载证词，但裁剪集不能单独证明整个窗口无某类动作；',
    '`gap-documented` 表示结论受证据缺口限制，包内保留了缺口位置与邻近帧；',
    '`evidence-incomplete` 表示交付引用的来源位置未齐备，复验不予通过。',
    '',
    '本包不包含任何未授权场次的动作记录或原始采集；包内结论只对 `scope.json` 列出的场次负责。',
    ''
  ].join('\n');
}

export async function buildPackage(options) {
  const { archiveRoot, receiptId, outDir } = options;
  if (!archiveRoot || !receiptId || !outDir) {
    throw new TypeError('buildPackage requires archiveRoot, receiptId and outDir');
  }
  if (!/^[0-9a-f]{64}$/.test(receiptId)) throw new TypeError('receiptId must be a SHA-256 receipt id');

  let requestInput = options.scope;
  if (!requestInput && options.scopeFile) {
    const raw = await readFile(options.scopeFile);
    try {
      requestInput = parseDocument(raw, 'scope');
    } catch (error) {
      throw new Error(`invalid scope file ${options.scopeFile}: ${error.message}`, { cause: error });
    }
  }
  const request = readScopeRequest(requestInput);

  const directory = resolve(outDir);
  await mkdir(directory, { recursive: true });
  if (existsSync(join(directory, MANIFEST_NAME))) {
    throw new Error(`refusing to overwrite an existing package manifest: ${join(directory, MANIFEST_NAME)}`);
  }

  // Sender-side original archive credential: replay verifies every archived
  // object digest and the recomputed report bytes before we extract anything.
  const replayed = await replayCase(archiveRoot, receiptId);
  const receipt = replayed.receipt;
  const report = replayed.report;
  const store = new ObjectStore(archiveRoot);
  const receiptBuffer = await store.read('receipts', receiptId, RECEIPT_LIMIT);
  const symbolsBuffer = await store.read('objects',
    receipt.objects.symbols.sha256, JSON_LIMIT, receipt.objects.symbols);
  const scheduleBuffer = await store.read('objects',
    receipt.objects.schedule.sha256, JSON_LIMIT, receipt.objects.schedule);

  const images = readSymbols(parseDocument(symbolsBuffer, 'symbols'));
  const scheduleDocument = parseDocument(scheduleBuffer, 'schedule');
  const schedule = readSchedule(scheduleDocument);
  const slotById = new Map();
  for (const slots of schedule.values()) {
    for (const slot of slots) slotById.set(slot.id, slot);
  }
  for (const id of request.sessionIds) {
    if (!slotById.has(id) || !report.screenings.some(row => row.id === id)) {
      throw new Error(`authorized session is not part of archived credential ${receiptId}: ${id}`);
    }
  }

  const decoded = await decodeCapture(store.streamObject(receipt.objects.capture, CAPTURE_LIMIT));
  const timeline = reconstruct(decoded, images);

  const capturePath = join(archiveRoot, 'objects', receipt.objects.capture.sha256);
  const captureHandle = await open(capturePath, 'r');
  const peekDevice = async offset => {
    const probe = Buffer.alloc(16);
    const { bytesRead } = await captureHandle.read(probe, 0, 16, offset);
    return bytesRead === 16 ? peekDeviceBytes(probe) : null;
  };

  let selection;
  try {
    selection = await selectEvidence({
      decoded, timeline, report, schedule,
      scopeIds: new Set(request.sessionIds),
      slotsById: slotById, peekDevice
    });
  } finally {
    await captureHandle.close();
  }

  const extracted = new Map();
  const frameResults = await readFramesAt(capturePath, selection.frames.map(frame => frame.offset));
  for (const result of frameResults) extracted.set(result.offset, result.bytes);

  // Materialize attributable gap regions (bounded).
  const gapEntries = [];
  for (const [index, gap] of selection.gaps.entries()) {
    if (gapEntries.length >= MAX_GAP_ARTIFACTS) {
      gapEntries.push({ ...gap, index, deferred: true });
      continue;
    }
    const regionLength = gap.code === 'bad-crc'
      ? FRAME_BYTES
      : Math.min(gap.length || FRAME_BYTES, MAX_GAP_REGION);
    const bytes = await readRegionAt(capturePath, gap.offset, regionLength);
    const fileName = `${String(index).padStart(2, '0')}-${gap.source}-${gap.code}-${gap.offset}.bin`
      .replace(/[^a-z0-9._-]/gi, '_');
    gapEntries.push({
      ...gap, index, fileName, bytes,
      regionTruncated: (gap.length || FRAME_BYTES) > MAX_GAP_REGION
    });
  }

  // Build the self-contained scope and the pruned plan.
  const scopeDocument = buildScopeDocument(request, slotById);
  const scopeBuffer = scopeDocumentBytes(scopeDocument);
  const scopeDigest = sha256(scopeBuffer);
  const scopedScheduleDocument = {
    version: 1,
    screenings: scheduleDocument.screenings.filter(row => request.sessionIds.includes(row.id))
  };
  const scopedScheduleBuffer = stableJson(scopedScheduleDocument);
  const scopedScheduleSha = sha256(scopedScheduleBuffer);

  // Independent package-only recomputation drives the honest support statement.
  const orderedFrameBuffers = selection.frames.map(frame => extracted.get(frame.offset));
  const packageReport = await runPackageAnalysis(orderedFrameBuffers, symbolsBuffer, scopedScheduleBuffer);
  const packagedOffsets = new Set(selection.frames.map(frame => frame.offset));
  const sessionVerdicts = request.sessionIds.map(id => {
    const archivedRow = report.screenings.find(row => row.id === id);
    return reconcileSession({
      archived: archivedRow,
      recomputedReport: packageReport,
      packagedSourceOffsets: packagedOffsets,
      hasGapArtifacts: selection.gaps.length > 0
    });
  });

  const statement = {
    format: 'delivery-statement/v1',
    note: '结论支持程度由包内帧按同一流水线重算得出；裁剪集只能支持其证据覆盖到的结论，不能外推到未包含的窗口与场次。',
    fullySupported: sessionVerdicts.filter(v => v.supportLevel === 'full-reproduction').map(v => v.sessionId),
    observationsVerified: sessionVerdicts.filter(v => v.supportLevel === 'observations-verified').map(v => v.sessionId),
    gapDocumented: sessionVerdicts.filter(v => v.supportLevel === 'gap-documented').map(v => v.sessionId),
    evidenceIncomplete: sessionVerdicts.filter(v => v.supportLevel === 'evidence-incomplete').map(v => v.sessionId),
    sessions: sessionVerdicts
  };

  const scopedRows = request.sessionIds.map(id => report.screenings.find(row => row.id === id));
  const totals = { clear: 0, review: 0, insufficient: 0 };
  for (const row of scopedRows) totals[row.disposition]++;
  const deliveryReport = {
    version: 1,
    kind: DELIVERY_REPORT_KIND,
    sourceReceiptId: receiptId,
    scopeDigest,
    scopeSessionIds: request.sessionIds,
    basis: {
      symbolsSha256: receipt.objects.symbols.sha256,
      scheduleSha256: scopedScheduleSha,
      sourceScheduleSha256: receipt.objects.schedule.sha256,
      archivedReportSha256: receipt.objects.report.sha256
    },
    totals,
    screenings: scopedRows,
    diagnostics: selection.gaps.map(gap => ({
      source: gap.source, code: gap.code, offset: gap.offset, length: gap.length,
      device: gap.device, details: gap.details
    })),
    statement
  };
  const reportBuffer = stableJson(deliveryReport);

  const handover = {
    format: 'evidence-package-handover/v1',
    packageId: null, // filled after the manifest is sealed
    sourceReceiptId: receiptId,
    scopeDigest,
    sessionIds: request.sessionIds,
    channel: request.channel,
    reference: request.reference,
    sourceCaptureSha256: receipt.objects.capture.sha256,
    sourceScheduleSha256: receipt.objects.schedule.sha256,
    includedFrameCount: selection.frames.length,
    gapCount: selection.gaps.length
  };
  const readmeBuffer = Buffer.from(readmeText(scopeDocument, handover), 'utf8');

  // ---- Write the package tree --------------------------------------------
  await mkdir(join(directory, FRAMES_DIR), { recursive: true });
  await mkdir(join(directory, GAPS_DIR), { recursive: true });
  await mkdir(join(directory, 'basis'), { recursive: true });
  await mkdir(join(directory, 'report'), { recursive: true });

  await writeFile(join(directory, SCOPE_NAME), scopeBuffer);
  await writeFile(join(directory, RECEIPT_PATH), receiptBuffer, { mode: 0o600 });
  await writeFile(join(directory, SYMBOLS_PATH), symbolsBuffer);
  await writeFile(join(directory, SCHEDULE_PATH), scopedScheduleBuffer);
  await writeFile(join(directory, REPORT_PATH), reportBuffer);
  await writeFile(join(directory, README_PATH), readmeBuffer);

  const frameLedger = [];
  for (const frame of selection.frames) {
    const bytes = extracted.get(frame.offset);
    const path = `${FRAMES_DIR}/${frame.offset}.bin`;
    await writeFile(join(directory, path), bytes);
    frameLedger.push({
      path,
      sourceOffset: frame.offset,
      bytes: bytes.length,
      sha256: sha256(bytes),
      sourceCaptureSha256: receipt.objects.capture.sha256,
      tier: frame.tier,
      record: frame.record,
      purposes: frame.purposes,
      support: frame.support
    });
  }

  const gapLedger = [];
  for (const gap of gapEntries) {
    if (gap.deferred) continue;
    const path = `${GAPS_DIR}/${gap.fileName}`;
    await writeFile(join(directory, path), gap.bytes);
    gapLedger.push({
      path,
      source: gap.source,
      code: gap.code,
      detectedError: gap.code === 'bad-crc' ? 'bad-crc' : gap.code,
      sourceOffset: gap.offset,
      length: gap.bytes.length,
      issueLength: gap.length,
      device: gap.device,
      sha256: sha256(gap.bytes),
      truncated: Boolean(gap.regionTruncated)
    });
  }

  const artifact = (path, buffer) => ({ path, sha256: sha256(buffer), bytes: buffer.length });
  const artifacts = [
    artifact(SCOPE_NAME, scopeBuffer),
    artifact(RECEIPT_PATH, receiptBuffer),
    artifact(SYMBOLS_PATH, symbolsBuffer),
    artifact(SCHEDULE_PATH, scopedScheduleBuffer),
    artifact(REPORT_PATH, reportBuffer),
    artifact(README_PATH, readmeBuffer)
  ];

  const manifest = {
    format: PACKAGE_FORMAT,
    schemaVersion: 1,
    generator: 'projection-evidence',
    source: {
      archiveReceiptId: receiptId,
      receiptPath: RECEIPT_PATH,
      receiptSha256: sha256(receiptBuffer),
      receiptBytes: receiptBuffer.length,
      analysis: receipt.analysis,
      objects: receipt.objects
    },
    scope: { path: SCOPE_NAME, digest: scopeDigest, sessionIds: request.sessionIds },
    basis: {
      symbols: { path: SYMBOLS_PATH, ...artifact(SYMBOLS_PATH, symbolsBuffer), sourceSha256: receipt.objects.symbols.sha256 },
      schedule: { path: SCHEDULE_PATH, ...artifact(SCHEDULE_PATH, scopedScheduleBuffer), sourceScheduleSha256: receipt.objects.schedule.sha256 }
    },
    report: artifact(REPORT_PATH, reportBuffer),
    readme: artifact(README_PATH, readmeBuffer),
    artifacts,
    frames: frameLedger,
    gaps: gapLedger,
    selection: {
      policy: 'scoped-frame-selection/v1',
      rules: POLICY_RULES,
      source: {
        byteLength: decoded.byteLength,
        frames: decoded.records.length,
        issueCount: decoded.issueCount
      },
      includedFrameCount: frameLedger.length,
      includedGapCount: gapLedger.length,
      devicesInScope: [...new Set(request.sessionIds.map(id => slotById.get(id).device))].sort((a, b) => a - b),
      excludedFrameCount: Math.max(0, decoded.records.length - frameLedger.length)
    }
  };

  const manifestBuffer = stableJson(manifest);
  await writeFile(join(directory, MANIFEST_NAME), manifestBuffer);
  const packageId = sha256(manifestBuffer);
  handover.packageId = packageId;

  const ledgerEntry = await recordDelivery(archiveRoot, {
    packageId,
    packageDirectory: directory,
    sourceReceiptId: receiptId,
    scopeDigest,
    sessionIds: request.sessionIds,
    frameCount: frameLedger.length,
    gapCount: gapLedger.length
  });

  // Dogfood the independent verifier before handing the package out.
  const verification = await verifyPackage(directory);
  if (!verification.verified) {
    throw new Error(`generated package failed self-verification: ${JSON.stringify(verification.checks)}`);
  }

  return {
    packageDir: directory,
    packageId,
    scopeDigest,
    handover,
    ledger: ledgerEntry,
    manifest,
    verification
  };
}

// Re-export for CLI convenience.
export { verifyPackage } from './verify.js';
export { listDeliveries } from './ledger.js';

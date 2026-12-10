import assert from 'node:assert/strict';
import test from 'node:test';
import { createHash } from 'node:crypto';
import { mkdtemp, rm, readFile, writeFile, cp, open } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { writeTrainingCapture } from '../capture/controller.js';
import { encodeFrame } from '../capture/frame.js';
import { ingestCase } from '../archive/case.js';
import { buildPackage, verifyPackage, listDeliveries } from '../delivery/index.js';

const entry = fileURLToPath(new URL('../bin/projection.js', import.meta.url));
const symbolsFixture = fileURLToPath(new URL('../fixtures/symbols.json', import.meta.url));
const scheduleFixture = fileURLToPath(new URL('../fixtures/schedule.json', import.meta.url));
const symbolsBytes = await readFile(symbolsFixture);
const scheduleBytes = await readFile(scheduleFixture);

const digest = buffer => createHash('sha256').update(buffer).digest('hex');

async function readAt(path, offset, length) {
  const handle = await open(path, 'r');
  try {
    const buffer = Buffer.alloc(length);
    let position = 0;
    while (position < length) {
      const read = await handle.read(buffer, position, length - position, offset + position);
      if (!read.bytesRead) break;
      position += read.bytesRead;
    }
    return buffer.subarray(0, position);
  } finally {
    await handle.close();
  }
}

async function walkFiles(directory) {
  const { readdir } = await import('node:fs/promises');
  const files = [];
  async function visit(dir, prefix) {
    for (const entry of await readdir(dir, { withFileTypes: true })) {
      const relative = prefix ? `${prefix}/${entry.name}` : entry.name;
      if (entry.isDirectory()) await visit(join(dir, entry.name), relative);
      else files.push(relative);
    }
  }
  await visit(directory, '');
  return files;
}

async function incidentFixture(t, profile = 'incident') {
  const directory = await mkdtemp(join(tmpdir(), 'delivery-test-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const paths = {
    capture: join(directory, `${profile}.lux`),
    schedule: join(directory, 'schedule.json'),
    symbols: join(directory, 'symbols.json')
  };
  await writeTrainingCapture(paths.capture, profile);
  await writeFile(paths.schedule, scheduleBytes);
  await writeFile(paths.symbols, symbolsBytes);
  const archive = join(directory, 'archive');
  const saved = await ingestCase(archive, paths);
  return { directory, archive, saved, paths };
}

const cityScope = { version: 1, sessions: ['city-matinee'], channel: 'duty-handover-test', reference: 'ref-city' };
const hillScope = { version: 1, sessions: ['hill-matinee'], channel: 'duty-handover-test', reference: 'ref-hill' };
const bothScope = { version: 1, sessions: ['city-matinee', 'hill-matinee'] };

test('city package is self-contained, traces every frame to the source offset and verifies the review conclusion', async t => {
  const { archive, saved, directory } = await incidentFixture(t);
  const packageDir = join(directory, 'pkg-city');
  const packed = await buildPackage({ archiveRoot: archive, receiptId: saved.id, scope: cityScope, outDir: packageDir });

  const manifestBytes = await readFile(join(packageDir, 'manifest.json'));
  assert.equal(packed.packageId, digest(manifestBytes));
  assert.equal(packed.scopeDigest, digest(await readFile(join(packageDir, 'scope.json'))));
  assert.equal(packed.handover.sourceReceiptId, saved.id);
  assert.equal(packed.handover.sourceCaptureSha256, saved.receipt.objects.capture.sha256);

  const verdict = await verifyPackage(packageDir, {
    expectReceipt: saved.id,
    expectScope: packed.scopeDigest,
    expectPackage: packed.packageId
  });
  assert.equal(verdict.verified, true, JSON.stringify(verdict.checks));
  assert.deepEqual(verdict.checks, []);
  assert.equal(verdict.packageId, packed.packageId);
  assert.equal(verdict.anchors.sourceReceiptId, saved.id);

  const session = verdict.sessions[0];
  assert.equal(session.sessionId, 'city-matinee');
  assert.equal(session.supportLevel, 'full-reproduction');
  assert.equal(session.archivedDisposition, 'review');
  assert.equal(session.packageDisposition, 'review');
  assert.equal(session.modelMatch, true);
  assert.deepEqual(verdict.recomputation.totals, { clear: 0, review: 1, insufficient: 0 });
  assert.deepEqual(verdict.recomputation.unattached, { unplannedDevice: 0, outsideWindow: 0, unknownTime: 0 });
  const interruption = session.supportedClaims.find(claim => claim.subject === 'signal-interruption');
  assert.equal(interruption.durationMs, 22);
  assert.equal(interruption.reasonCode, 7);
  const picture = session.supportedClaims.find(claim => claim.subject === 'picture');
  assert.equal(picture.state, 'late');
  assert.equal(picture.delayMs, 5);

  const manifest = JSON.parse(manifestBytes.toString('utf8'));
  assert.equal(manifest.format, 'lux-evidence-package/v1');
  assert.equal(manifest.frames.length, 18);
  assert.ok(manifest.frames.every(frame => frame.record.device === 1));
  const pictureFrame = manifest.frames.find(frame => frame.sourceOffset === 480);
  assert.equal(pictureFrame.record.kind, 'sample');
  assert.equal(pictureFrame.record.seq, 6);
  assert.equal(pictureFrame.record.pc, 0x101034);
  assert.ok(pictureFrame.purposes['city-matinee'].includes('picture'));
  assert.ok(manifest.frames.some(frame => frame.sourceOffset === 0 && frame.record.kind === 'boot'));
  assert.ok(manifest.frames.some(frame => frame.sourceOffset === 80 && frame.record.kind === 'clock'));
  assert.ok(manifest.frames.some(frame => frame.sourceOffset === 1240 && frame.record.kind === 'clock'));
  assert.ok(manifest.frames.some(frame => frame.sourceOffset === 160 && frame.record.kind === 'load'));
  assert.ok(manifest.frames.some(frame => frame.sourceOffset === 800 && frame.record.kind === 'sample'));
  assert.ok(manifest.frames.some(frame => frame.sourceOffset === 960 && frame.record.kind === 'sample'));

  // Every packaged raw frame is byte-identical to the archived original at
  // the declared source offset: independent return-to-source is possible.
  const captureObject = join(archive, 'objects', saved.receipt.objects.capture.sha256);
  for (const frame of manifest.frames) {
    const packaged = await readFile(join(packageDir, frame.path));
    const source = await readAt(captureObject, frame.sourceOffset, 40);
    assert.equal(packaged.length, 40);
    assert.ok(packaged.equals(source), `frame at ${frame.sourceOffset} differs from source`);
    assert.equal(digest(packaged), frame.sha256);
  }

  // Sender-side delivery ledger ties package, credential and scope together.
  const deliveries = await listDeliveries(archive);
  assert.equal(deliveries.length, 1);
  assert.equal(deliveries[0].packageId, packed.packageId);
  assert.equal(deliveries[0].sourceReceiptId, saved.id);
  assert.equal(deliveries[0].scopeDigest, packed.scopeDigest);
  assert.deepEqual(deliveries[0].sessionIds, ['city-matinee']);
});

test('city-only package contains no trace of the other hall or its records', async t => {
  const { archive, saved, directory } = await incidentFixture(t);
  const packageDir = join(directory, 'pkg-city');
  const packed = await buildPackage({ archiveRoot: archive, receiptId: saved.id, scope: cityScope, outDir: packageDir });
  const verdict = await verifyPackage(packageDir);
  assert.equal(verdict.verified, true, JSON.stringify(verdict.checks));

  for (const relative of await walkFiles(packageDir)) {
    const bytes = await readFile(join(packageDir, relative));
    assert.ok(!bytes.includes(Buffer.from('hill-matinee')), `hill session id leaked into ${relative}`);
    assert.ok(!bytes.includes(Buffer.from('Training Hill Hall')), `hill venue leaked into ${relative}`);
  }
  const scope = JSON.parse(await readFile(join(packageDir, 'scope.json'), 'utf8'));
  assert.deepEqual(scope.sessionIds, ['city-matinee']);
  assert.deepEqual(scope.assignments.map(item => item.device), [1]);
  const schedule = JSON.parse(await readFile(join(packageDir, 'basis/schedule.json'), 'utf8'));
  assert.deepEqual(schedule.screenings.map(row => row.id), ['city-matinee']);

  // Wrong handover anchors are rejected even though the package is internally sound.
  const wrongReceipt = await verifyPackage(packageDir, { expectReceipt: 'a'.repeat(64) });
  assert.equal(wrongReceipt.verified, false);
  assert.ok(wrongReceipt.checks.some(check => check.code === 'anchor-receipt-mismatch'));
  const wrongScope = await verifyPackage(packageDir, { expectScope: 'b'.repeat(64) });
  assert.ok(wrongScope.checks.some(check => check.code === 'anchor-scope-mismatch'));
  const wrongPackage = await verifyPackage(packageDir, { expectPackage: 'c'.repeat(64) });
  assert.ok(wrongPackage.checks.some(check => check.code === 'anchor-package-mismatch'));
  assert.equal(packed.packageId.length, 64);
});

test('hill-only package reproduces the clear conclusion and excludes city data', async t => {
  const { archive, saved, directory } = await incidentFixture(t);
  const packageDir = join(directory, 'pkg-hill');
  await buildPackage({ archiveRoot: archive, receiptId: saved.id, scope: hillScope, outDir: packageDir });
  const verdict = await verifyPackage(packageDir);
  assert.equal(verdict.verified, true, JSON.stringify(verdict.checks));
  assert.equal(verdict.integrity.framesChecked, 14);
  const session = verdict.sessions[0];
  assert.equal(session.sessionId, 'hill-matinee');
  assert.equal(session.supportLevel, 'full-reproduction');
  assert.equal(session.archivedDisposition, 'clear');
  assert.equal(session.packageDisposition, 'clear');
  const manifest = JSON.parse(await readFile(join(packageDir, 'manifest.json'), 'utf8'));
  assert.ok(manifest.frames.every(frame => frame.record.device === 2));
  const picture = manifest.frames.find(frame => frame.sourceOffset === 520);
  assert.equal(picture.record.pc, 0x241034);
  for (const relative of await walkFiles(packageDir)) {
    const bytes = await readFile(join(packageDir, relative));
    assert.ok(!bytes.includes(Buffer.from('city-matinee')), `city session leaked into ${relative}`);
    assert.ok(!bytes.includes(Buffer.from('Training City Hall')), `city venue leaked into ${relative}`);
  }
});

test('a scope granting both halls yields both verdicts from one package', async t => {
  const { archive, saved, directory } = await incidentFixture(t);
  const packageDir = join(directory, 'pkg-both');
  await buildPackage({ archiveRoot: archive, receiptId: saved.id, scope: bothScope, outDir: packageDir });
  const verdict = await verifyPackage(packageDir);
  assert.equal(verdict.verified, true, JSON.stringify(verdict.checks));
  assert.equal(verdict.integrity.framesChecked, 32);
  assert.deepEqual(verdict.sessions.map(session => [session.sessionId, session.supportLevel]), [
    ['city-matinee', 'full-reproduction'],
    ['hill-matinee', 'full-reproduction']
  ]);
  assert.deepEqual(verdict.recomputation.totals, { clear: 1, review: 1, insufficient: 0 });
  const manifest = JSON.parse(await readFile(join(packageDir, 'manifest.json'), 'utf8'));
  assert.equal(manifest.selection.excludedFrameCount, 0);
});

test('packing is deterministic for identical archive and scope and rejects bad authorization', async t => {
  const { archive, saved, directory } = await incidentFixture(t);
  const first = join(directory, 'pkg-a');
  const second = join(directory, 'pkg-b');
  const a = await buildPackage({ archiveRoot: archive, receiptId: saved.id, scope: cityScope, outDir: first });
  const b = await buildPackage({ archiveRoot: archive, receiptId: saved.id, scope: cityScope, outDir: second });
  assert.equal(a.packageId, b.packageId);
  assert.equal(digest(await readFile(join(first, 'manifest.json'))), a.packageId);

  await assert.rejects(
    () => buildPackage({ archiveRoot: archive, receiptId: saved.id, scope: { version: 1, sessions: ['ghost-session'] }, outDir: join(directory, 'x1') }),
    /not part of archived credential/
  );
  await assert.rejects(
    () => buildPackage({ archiveRoot: archive, receiptId: saved.id, scope: { version: 1, sessions: ['city-matinee', 'city-matinee'] }, outDir: join(directory, 'x2') }),
    /duplicate authorized session/
  );
  await assert.rejects(
    () => buildPackage({ archiveRoot: archive, receiptId: saved.id, scope: { version: 2, sessions: ['city-matinee'] }, outDir: join(directory, 'x3') }),
    /scope must contain version 1/
  );
  await assert.rejects(
    () => buildPackage({ archiveRoot: archive, receiptId: 'not-a-digest', scope: cityScope, outDir: join(directory, 'x4') }),
    /SHA-256 receipt id/
  );
  await assert.rejects(
    () => buildPackage({ archiveRoot: archive, receiptId: saved.id, scope: cityScope, outDir: first }),
    /refusing to overwrite an existing package manifest/
  );
});

test('verification detects replaced frames, missing files, extra files and scope changes', async t => {
  const { archive, saved, directory } = await incidentFixture(t);
  const original = join(directory, 'pkg-city');
  const packed = await buildPackage({ archiveRoot: archive, receiptId: saved.id, scope: cityScope, outDir: original });

  // 1. A replaced/tampered frame byte is caught by hash and CRC checks.
  const tamperedFrame = join(directory, 'tamper-frame');
  await cp(original, tamperedFrame, { recursive: true });
  const framePath = join(tamperedFrame, 'frames', '480.bin');
  const frameBytes = await readFile(framePath);
  frameBytes[31] ^= 1;
  await writeFile(framePath, frameBytes);
  const tampered = await verifyPackage(tamperedFrame);
  assert.equal(tampered.verified, false);
  assert.ok(tampered.checks.some(check => check.code === 'frame-hash-mismatch'));
  assert.ok(tampered.checks.some(check => check.code === 'frame-invalid'));

  const cli = spawnSync(process.execPath, [entry, 'verify-package', '--package', tamperedFrame], { encoding: 'utf8' });
  assert.equal(cli.status, 1);
  const cliVerdict = JSON.parse(cli.stdout);
  assert.equal(cliVerdict.verified, false);
  assert.ok(cliVerdict.checks.some(check => check.code === 'frame-hash-mismatch'));

  // 2. A deleted frame is a missing evidence file.
  const missingFrame = join(directory, 'missing-frame');
  await cp(original, missingFrame, { recursive: true });
  await rm(join(missingFrame, 'frames', '480.bin'));
  const missing = await verifyPackage(missingFrame);
  assert.equal(missing.verified, false);
  assert.ok(missing.checks.some(check => check.code === 'frame-missing'));

  // 3. An injected file is not in the manifest.
  const extraFile = join(directory, 'extra-file');
  await cp(original, extraFile, { recursive: true });
  await writeFile(join(extraFile, 'frames', 'intruder.bin'), await readFile(join(original, 'frames', '0.bin')));
  const extra = await verifyPackage(extraFile);
  assert.equal(extra.verified, false);
  assert.ok(extra.checks.some(check => check.code === 'unexpected-file'));

  // 4. Altering scope.json breaks its digest commitment.
  const alteredScope = join(directory, 'altered-scope');
  await cp(original, alteredScope, { recursive: true });
  const scopePath = join(alteredScope, 'scope.json');
  const scopeDocument = JSON.parse(await readFile(scopePath, 'utf8'));
  scopeDocument.channel = 'changed-after-handover';
  await writeFile(scopePath, JSON.stringify(scopeDocument, null, 2) + '\n');
  const altered = await verifyPackage(alteredScope, { expectScope: packed.scopeDigest });
  assert.equal(altered.verified, false);
  assert.ok(altered.checks.some(check => check.code === 'scope-digest-mismatch'));

  // 5. Expanding the authorization to another session is contradicted by the
  // pruned schedule and by the handover scope digest.
  const expandedScope = join(directory, 'expanded-scope');
  await cp(original, expandedScope, { recursive: true });
  const fullSchedule = JSON.parse(scheduleBytes.toString('utf8'));
  const byId = new Map(fullSchedule.screenings.map(row => [row.id, row]));
  const forgedScope = {
    format: 'authorized-scope/v1', version: 1,
    sessionIds: ['city-matinee', 'hill-matinee'],
    assignments: [byId.get('city-matinee'), byId.get('hill-matinee')]
  };
  await writeFile(join(expandedScope, 'scope.json'), JSON.stringify(forgedScope, null, 2) + '\n');
  const expanded = await verifyPackage(expandedScope, { expectScope: packed.scopeDigest });
  assert.equal(expanded.verified, false);
  assert.ok(expanded.checks.some(check => check.code === 'scope-digest-mismatch'));
  assert.ok(expanded.checks.some(check => check.code === 'scope-schedule-mismatch'));

  // 6. Editing the manifest itself changes packageId; the handover-confirmed
  // package id catches a repackaged/modified manifest even when internal
  // hashes are otherwise untouched.
  const editedManifest = join(directory, 'edited-manifest');
  await cp(original, editedManifest, { recursive: true });
  const manifestPath = join(editedManifest, 'manifest.json');
  const manifest = JSON.parse(await readFile(manifestPath, 'utf8'));
  manifest.generator = 'tampered-generator';
  await writeFile(manifestPath, JSON.stringify(manifest, null, 2) + '\n');
  const editedInternal = await verifyPackage(editedManifest);
  assert.equal(editedInternal.packageId, digest(await readFile(manifestPath)));
  assert.notEqual(editedInternal.packageId, packed.packageId);
  const editedAnchored = await verifyPackage(editedManifest, { expectPackage: packed.packageId });
  assert.equal(editedAnchored.verified, false);
  assert.ok(editedAnchored.checks.some(check => check.code === 'anchor-package-mismatch'));
});

test('a valid frame swapped for another source frame is caught by record ledger', async t => {
  const { archive, saved, directory } = await incidentFixture(t);
  const original = join(directory, 'pkg-city');
  await buildPackage({ archiveRoot: archive, receiptId: saved.id, scope: cityScope, outDir: original });
  const swapped = join(directory, 'swapped');
  await cp(original, swapped, { recursive: true });
  // Replace the picture frame at source offset 480 with the request frame from
  // offset 320 (both valid CRC frames) without updating the manifest ledger.
  await writeFile(join(swapped, 'frames', '480.bin'), await readFile(join(original, 'frames', '320.bin')));
  const verdict = await verifyPackage(swapped);
  assert.equal(verdict.verified, false);
  assert.ok(verdict.checks.some(check => check.code === 'frame-hash-mismatch'));
  assert.ok(verdict.checks.some(check => check.code === 'frame-record-mismatch'));
});

test('same-device adjacent session: granted alpha proof is complete while beta action frames stay out', async t => {
  const directory = await mkdtemp(join(tmpdir(), 'delivery-adjacent-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const T = 1_800_000_000_000;
  const device = 9;
  const base = 0x101000;
  const frame = (seq, kind, fields = {}, tick = seq * 10) =>
    encodeFrame({ kind, device, seq, tick, ...fields });

  const frames = [
    frame(0, 'boot', { epoch: 7 }, 0),
    frame(1, 'clock', { wallMs: T }, 0),
    frame(2, 'load', { image: 1, base, span: 0x100, generation: 1 }, 0),
    frame(3, 'heartbeat', {}, 120),
    frame(4, 'sample', { pc: base + 0x14, value: 0 }, 120),
    frame(5, 'heartbeat', {}, 180),
    frame(6, 'sample', { pc: base + 0x34, value: 0 }, 180),
    frame(7, 'heartbeat', {}, 240),
    frame(8, 'sample', { pc: base + 0x78, value: 0 }, 240),
    frame(9, 'heartbeat', {}, 300),
    frame(10, 'sample', { pc: base + 0xf4, value: 0 }, 300),
    frame(11, 'heartbeat', {}, 500),
    frame(12, 'clock', { wallMs: T + 500 }, 500),
    frame(13, 'heartbeat', {}, 700),
    frame(14, 'sample', { pc: base + 0x14, value: 0 }, 700),
    frame(15, 'heartbeat', {}, 800),
    frame(16, 'sample', { pc: base + 0x34, value: 0 }, 800),
    frame(17, 'heartbeat', {}, 900),
    frame(18, 'sample', { pc: base + 0x78, value: 0 }, 900),
    frame(19, 'heartbeat', {}, 1000),
    frame(20, 'sample', { pc: base + 0xf4, value: 0 }, 1000),
    frame(21, 'heartbeat', {}, 1100),
    frame(22, 'clock', { wallMs: T + 1100 }, 1100)
  ];
  const capturePath = join(directory, 'adjacent.lux');
  await writeFile(capturePath, Buffer.concat(frames));
  const schedule = {
    version: 1,
    screenings: [
      { id: 'alpha-matinee', venue: 'Alpha Hall', device, opensMs: T + 100, closesMs: T + 500,
        pictureDueMs: T + 200, assistDueMs: T + 300, assistRequired: true },
      { id: 'beta-matinee', venue: 'Beta Hall', device, opensMs: T + 700, closesMs: T + 1100,
        pictureDueMs: T + 800, assistDueMs: T + 900, assistRequired: true }
    ]
  };
  const schedulePath = join(directory, 'adjacent-schedule.json');
  await writeFile(schedulePath, JSON.stringify(schedule));
  const archive = join(directory, 'archive');
  const saved = await ingestCase(archive, { capture: capturePath, symbols: symbolsFixture, schedule: schedulePath });

  const packageDir = join(directory, 'pkg-alpha');
  const packed = await buildPackage({
    archiveRoot: archive, receiptId: saved.id,
    scope: { version: 1, sessions: ['alpha-matinee'] },
    outDir: packageDir
  });
  const verdict = await verifyPackage(packageDir, {
    expectReceipt: saved.id, expectScope: packed.scopeDigest, expectPackage: packed.packageId
  });
  assert.equal(verdict.verified, true, JSON.stringify(verdict.checks));
  const alpha = verdict.sessions[0];
  assert.equal(alpha.supportLevel, 'full-reproduction');
  assert.equal(alpha.archivedDisposition, 'clear');
  assert.equal(alpha.packageDisposition, 'clear');
  assert.deepEqual(verdict.recomputation.totals, { clear: 1, review: 0, insufficient: 0 });
  assert.deepEqual(verdict.recomputation.unattached, { unplannedDevice: 0, outsideWindow: 0, unknownTime: 0 });

  const manifest = JSON.parse(await readFile(join(packageDir, 'manifest.json'), 'utf8'));
  const sampleSeqs = manifest.frames.filter(frame => frame.record.kind === 'sample').map(frame => frame.record.seq).sort((a, b) => a - b);
  assert.deepEqual(sampleSeqs, [4, 6, 8, 10]);
  const packagedOffsets = new Set(manifest.frames.map(frame => frame.sourceOffset));
  for (const betaOffset of [560, 640, 720, 800]) assert.ok(!packagedOffsets.has(betaOffset), `beta action frame ${betaOffset} leaked`);
  for (const relative of await walkFiles(packageDir)) {
    const bytes = await readFile(join(packageDir, relative));
    assert.ok(!bytes.includes(Buffer.from('beta-matinee')), `beta id leaked into ${relative}`);
    assert.ok(!bytes.includes(Buffer.from('Beta Hall')), `beta venue leaked into ${relative}`);
  }
  // The alpha close clock at source offset 480 and the neighboring boundary
  // heartbeat at 520 are present as allowed context.
  assert.ok(packagedOffsets.has(480));
  assert.ok(packagedOffsets.has(520));
});

test('package verification CLI writes a receipt and the deliveries command lists sender records', async t => {
  const { archive, saved, directory } = await incidentFixture(t);
  const packageDir = join(directory, 'pkg-cli');
  await buildPackage({ archiveRoot: archive, receiptId: saved.id, scope: cityScope, outDir: packageDir });
  const receiptOut = join(directory, 'verification-receipt.json');
  const verifyCli = spawnSync(process.execPath, [
    entry, 'verify-package', '--package', packageDir, '--receipt-out', receiptOut
  ], { encoding: 'utf8' });
  assert.equal(verifyCli.status, 0, verifyCli.stderr);
  const verdict = JSON.parse(verifyCli.stdout);
  assert.equal(verdict.verified, true);
  const savedReceipt = JSON.parse(await readFile(receiptOut, 'utf8'));
  assert.equal(savedReceipt.packageId, verdict.packageId);
  assert.equal(savedReceipt.sessions[0].sessionId, 'city-matinee');

  const deliveriesCli = spawnSync(process.execPath, [entry, 'deliveries', '--archive', archive], { encoding: 'utf8' });
  assert.equal(deliveriesCli.status, 0, deliveriesCli.stderr);
  const listed = JSON.parse(deliveriesCli.stdout);
  assert.equal(listed.deliveries.length, 1);
  assert.equal(listed.deliveries[0].sourceReceiptId, saved.id);

  const packCli = spawnSync(process.execPath, [
    entry, 'pack', '--archive', archive, '--id', saved.id,
    '--scope', scheduleFixture, // intentionally wrong shape path? no: scope expects a scope file
    '--out', join(directory, 'should-not-exist')
  ], { encoding: 'utf8' });
  // A schedule document is not an authorized-scope request: nonzero exit.
  assert.notEqual(packCli.status, 0);
});

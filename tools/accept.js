import assert from 'node:assert/strict';
import { mkdir, mkdtemp, readFile, rm, writeFile, cp, readdir } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { execFile, spawnSync } from 'node:child_process';
import { promisify } from 'node:util';
import { performance } from 'node:perf_hooks';
import { fileURLToPath } from 'node:url';

const exec = promisify(execFile);
const entry = fileURLToPath(new URL('../bin/projection.js', import.meta.url));
const symbols = fileURLToPath(new URL('../fixtures/symbols.json', import.meta.url));
const schedule = fileURLToPath(new URL('../fixtures/schedule.json', import.meta.url));

async function listFiles(directory) {
  const files = [];
  async function visit(dir) {
    for (const item of await readdir(dir, { withFileTypes: true })) {
      const path = join(dir, item.name);
      if (item.isDirectory()) await visit(path);
      else files.push(path);
    }
  }
  await visit(directory);
  return files;
}
const directory = await mkdtemp(join(tmpdir(), 'projection-accept-'));
const archive = join(directory, 'archive');
const input = profile => join(directory, profile + '.lux');
const common = profile => ['--capture', input(profile), '--symbols', symbols, '--schedule', schedule];

async function command(...args) {
  const { stdout } = await exec(process.execPath, [entry, ...args],
    { maxBuffer: 4 * 1024 * 1024, timeout: 10_000, windowsHide: true });
  return JSON.parse(stdout);
}

const start = performance.now();
try {
  await mkdir(archive);
  for (const profile of ['incident', 'clear', 'incomplete']) {
    await command('capture', '--out', input(profile), '--profile', profile);
    assert.ok((await readFile(input(profile))).length > 100);
  }
  const healthy = await command('analyze', ...common('clear'));
  assert.equal(healthy.screenings.find(slot => slot.id === 'hill-matinee').disposition, 'clear');
  const damaged = await command('analyze', ...common('incomplete'));
  const city = damaged.screenings.find(slot => slot.id === 'city-matinee');
  assert.equal(city.disposition, 'insufficient');
  assert.equal(city.picture.state, 'undetermined');
  assert.ok(damaged.capture.issues.some(issue => issue.code === 'bad-crc'));
  const saved = await command('ingest', '--archive', archive, ...common('incident'));
  const repeated = await command('ingest', '--archive', archive, ...common('incident'));
  assert.equal(repeated.id, saved.id);
  const checked = await command('replay', '--archive', archive, '--id', saved.id);
  assert.deepEqual(checked.report.totals, { clear: 1, review: 1, insufficient: 0 });
  const detail = await command('investigate', '--archive', archive, '--id', saved.id,
    '--screening', 'city-matinee');
  assert.ok(detail.checks.some(item => item.kind === 'deadline-observed' && item.detail.delayMs === 5));
  const interruption = detail.checks.find(item => item.kind === 'signal-interruption');
  assert.equal(interruption.detail.durationMs, 22);
  assert.ok(detail.frames.some(frame => frame.record.kind === 'load'));
  assert.ok(detail.frames.every(frame => frame.status === 'verified-frame'));

  // Authorized-session evidence packages: city-only delivery and offline verify.
  const cityScopeFile = join(directory, 'city-scope.json');
  await writeFile(cityScopeFile, JSON.stringify({
    version: 1, sessions: ['city-matinee'],
    channel: 'acceptance-duty-handover', reference: 'accept-007'
  }));
  const cityPackage = join(directory, 'pkg-city');
  const cityHandoverFile = join(directory, 'city-handover.json');
  const packedCity = await command('pack', '--archive', archive, '--id', saved.id,
    '--scope', cityScopeFile, '--out', cityPackage, '--handover-out', cityHandoverFile);
  assert.equal(packedCity.frameCount, 18);
  assert.equal(packedCity.verification.verified, true);
  const cityVerificationReceipt = join(directory, 'city-verification.json');
  const verifiedCity = await command('verify-package', '--package', cityPackage,
    '--expect-receipt', saved.id, '--expect-scope', packedCity.scopeDigest,
    '--expect-package', packedCity.packageId, '--receipt-out', cityVerificationReceipt);
  assert.equal(verifiedCity.verified, true);
  const cityVerdict = verifiedCity.sessions.find(item => item.sessionId === 'city-matinee');
  assert.equal(cityVerdict.supportLevel, 'full-reproduction');
  assert.equal(cityVerdict.archivedDisposition, 'review');
  assert.ok((await readFile(cityHandoverFile, 'utf8')).includes(packedCity.packageId));
  assert.ok((await readFile(cityVerificationReceipt, 'utf8')).includes('full-reproduction'));
  for (const file of await listFiles(cityPackage)) {
    const content = await readFile(file);
    assert.ok(!content.includes(Buffer.from('hill-matinee')), `hill id leaked into ${file}`);
    assert.ok(!content.includes(Buffer.from('Training Hill Hall')), `hill venue leaked into ${file}`);
  }

  // Hill-only package gives the symmetric isolation guarantee.
  const hillScopeFile = join(directory, 'hill-scope.json');
  await writeFile(hillScopeFile, JSON.stringify({ version: 1, sessions: ['hill-matinee'] }));
  const hillPackage = join(directory, 'pkg-hill');
  const packedHill = await command('pack', '--archive', archive, '--id', saved.id,
    '--scope', hillScopeFile, '--out', hillPackage);
  assert.equal(packedHill.frameCount, 14);
  assert.equal(packedHill.verification.sessions[0].supportLevel, 'full-reproduction');
  const verifiedHill = await command('verify-package', '--package', hillPackage);
  assert.equal(verifiedHill.verified, true);
  assert.equal(verifiedHill.sessions[0].packageDisposition, 'clear');
  for (const file of await listFiles(hillPackage)) {
    assert.ok(!(await readFile(file)).includes(Buffer.from('city-matinee')), `city id leaked into ${file}`);
  }

  // A tampered package is rejected by the CLI with a structured verdict and exit 1.
  const tamperedPackage = join(directory, 'pkg-tampered');
  await cp(cityPackage, tamperedPackage, { recursive: true });
  const tamperedFrame = join(tamperedPackage, 'frames', '480.bin');
  const tamperedBytes = await readFile(tamperedFrame);
  tamperedBytes[31] ^= 1;
  await writeFile(tamperedFrame, tamperedBytes);
  const tamperRun = spawnSync(process.execPath, [entry, 'verify-package', '--package', tamperedPackage],
    { encoding: 'utf8', timeout: 10_000, windowsHide: true });
  assert.equal(tamperRun.status, 1);
  const tamperVerdict = JSON.parse(tamperRun.stdout);
  assert.equal(tamperVerdict.verified, false);
  assert.ok(tamperVerdict.checks.some(check => check.code === 'frame-hash-mismatch'));

  // Sender delivery ledger is queryable and records both handovers.
  const deliveries = await command('deliveries', '--archive', archive);
  assert.equal(deliveries.deliveries.length, 2);
  assert.ok(deliveries.deliveries.some(item => item.packageId === packedCity.packageId));

  const elapsedMs = Math.round(performance.now() - start);
  assert.ok(elapsedMs < 25_000);
  console.log(JSON.stringify({
    profiles: ['incident', 'clear', 'incomplete'],
    totals: checked.report.totals,
    corroboratingFrames: detail.frames.length,
    evidencePackages: {
      city: { frames: packedCity.frameCount, verdict: cityVerdict.supportLevel },
      hill: { frames: packedHill.frameCount, verdict: verifiedHill.sessions[0].supportLevel },
      tamperDetected: tamperVerdict.checks.some(check => check.code === 'frame-hash-mismatch'),
      ledgerEntries: deliveries.deliveries.length
    },
    elapsedMs
  }));
} finally {
  await rm(directory, { recursive: true, force: true });
}

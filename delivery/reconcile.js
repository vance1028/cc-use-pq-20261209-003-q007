import { isDeepStrictEqual } from 'node:util';
import { analyzeCapture } from '../screening/analyze.js';

/**
 * Physical coordinates differ between the original interleaved capture and the
 * trimmed package mini-capture (the same frame lives at another byte offset).
 * Claim comparison therefore keeps only device/sequence/address/time facts and
 * the verdict state, never physical offsets.
 */
export function cueKey(event) {
  return {
    device: event.device,
    seq: event.seq,
    pc: event.pc,
    wallMs: event.wallMs ?? null
  };
}

function markerModel(marker) {
  return {
    state: marker.state,
    delayMs: marker.delayMs ?? null,
    cues: (marker.evidence ?? []).map(cueKey)
  };
}

export function claimModel(row) {
  return {
    id: row.id,
    disposition: row.disposition,
    coverage: row.coverage,
    request: markerModel(row.request),
    picture: markerModel(row.picture),
    assist: markerModel(row.assist),
    stop: markerModel(row.stop),
    interruptions: (row.interruptions ?? []).map(entry => ({
      state: entry.state,
      durationMs: entry.durationMs ?? null,
      reasonCode: entry.reasonCode ?? null,
      cues: (entry.evidence ?? []).map(cueKey)
    })),
    notices: (row.notices ?? []).map(notice => ({
      code: notice.code,
      device: notice.device,
      seq: notice.seq,
      pc: notice.pc,
      wallMs: notice.wallMs ?? null
    }))
  };
}

/** Every source byte offset the archived screening conclusion cites. */
export function requiredSourceOffsets(row) {
  const offsets = new Set();
  const visitEvent = event => {
    if (!event) return;
    if (Number.isSafeInteger(event.offset)) offsets.add(event.offset);
    if (Number.isSafeInteger(event.loadOffset)) offsets.add(event.loadOffset);
    if (Number.isSafeInteger(event.bootOffset)) offsets.add(event.bootOffset);
    for (const clockOffset of event.clockOffsets ?? []) {
      if (Number.isSafeInteger(clockOffset)) offsets.add(clockOffset);
    }
  };
  for (const name of ['request', 'picture', 'assist', 'stop']) {
    for (const event of row[name]?.evidence ?? []) visitEvent(event);
  }
  for (const interruption of row.interruptions ?? []) {
    for (const event of interruption.evidence ?? []) visitEvent(event);
  }
  for (const notice of row.notices ?? []) visitEvent(notice);
  return offsets;
}

function diffLeaves(actual, expected, path = '', out = []) {
  if (isDeepStrictEqual(actual, expected)) return out;
  if (actual === null || expected === null || typeof actual !== 'object' ||
      typeof expected !== 'object' || Array.isArray(actual) !== Array.isArray(expected)) {
    out.push({ path: path || '$', archived: expected ?? null, recomputed: actual ?? null });
    return out;
  }
  const keys = new Set([...Object.keys(expected ?? {}), ...Object.keys(actual ?? {})]);
  for (const key of [...keys].sort()) {
    diffLeaves(actual?.[key], expected?.[key], path ? `${path}.${key}` : key, out);
    if (out.length >= 24) break;
  }
  return out;
}

export async function runPackageAnalysis(frameBuffers, symbolsBytes, scheduleBytes) {
  async function* chunks() {
    for (const buffer of frameBuffers) yield buffer;
  }
  return analyzeCapture(chunks(), symbolsBytes, scheduleBytes);
}

/**
 * Reconcile the archived (sender-side, full-archive) screening row with the
 * row independently recomputed from the package's raw frames.
 *
 * supportLevel:
 *  - full-reproduction: package bytes reproduce the archived claim model and
 *    every cited source position is present;
 *  - observations-verified: the specific action/clock/loading frames backing
 *    observed claims are present and hash/CRC verified, but the trimmed set
 *    cannot reproduce the whole-window conclusion;
 *  - gap-documented: the session is dominated by a documented evidence gap
 *    (e.g. a corrupted frame) and the package preserves the gap witnesses;
 *  - evidence-incomplete: cited positions are missing from the package.
 */
export function reconcileSession({ archived, recomputedReport, packagedSourceOffsets, hasGapArtifacts }) {
  const recomputed = recomputedReport.screenings.find(row => row.id === archived.id) ?? null;
  const required = requiredSourceOffsets(archived);
  const missingSourceOffsets = [...required].filter(offset => !packagedSourceOffsets.has(offset))
    .sort((a, b) => a - b);
  const modelMatch = recomputed !== null &&
    isDeepStrictEqual(claimModel(archived), claimModel(recomputed));
  const differences = recomputed ? diffLeaves(claimModel(recomputed), claimModel(archived)) : [
    { path: 'screening', archived: archived.disposition, recomputed: null }
  ];

  const actionOffsets = new Set();
  for (const name of ['request', 'picture', 'assist', 'stop']) {
    const marker = archived[name];
    if (marker && marker.state !== 'undetermined' && marker.state !== 'missing') {
      for (const event of marker.evidence ?? []) actionOffsets.add(event.offset);
    }
  }
  for (const interruption of archived.interruptions ?? []) {
    for (const event of interruption.evidence ?? []) actionOffsets.add(event.offset);
  }
  for (const notice of archived.notices ?? []) actionOffsets.add(notice.offset);
  const missingActionOffsets = [...actionOffsets]
    .filter(offset => !packagedSourceOffsets.has(offset)).sort((a, b) => a - b);

  let supportLevel;
  if (modelMatch && missingSourceOffsets.length === 0) {
    supportLevel = 'full-reproduction';
  } else if (missingActionOffsets.length === 0 && actionOffsets.size > 0) {
    supportLevel = 'observations-verified';
  } else if (hasGapArtifacts) {
    supportLevel = 'gap-documented';
  } else {
    supportLevel = 'evidence-incomplete';
  }

  const supportedClaims = describeClaims(archived);
  const gaps = [];
  if (!modelMatch) {
    gaps.push({
      code: 'package-recomputation-differs',
      message: 'the trimmed frame set does not reproduce the archived screening model; see differences',
      differences
    });
  }
  if (missingSourceOffsets.length) {
    gaps.push({ code: 'cited-source-positions-absent', offsets: missingSourceOffsets });
  }
  if (recomputed && recomputed.coverage !== archived.coverage) {
    gaps.push({
      code: 'coverage-level-changed',
      archivedCoverage: archived.coverage,
      packageCoverage: recomputed.coverage
    });
  }

  return {
    sessionId: archived.id,
    venue: archived.venue,
    device: archived.device,
    window: archived.window,
    archivedDisposition: archived.disposition,
    packageDisposition: recomputed?.disposition ?? null,
    archivedCoverage: archived.coverage,
    packageCoverage: recomputed?.coverage ?? null,
    supportLevel,
    modelMatch,
    missingSourceOffsets,
    missingActionOffsets,
    supportedClaims,
    gaps
  };
}

function describeClaims(row) {
  const claims = [];
  for (const name of ['request', 'picture', 'assist', 'stop']) {
    const marker = row[name];
    if (!marker) continue;
    claims.push({
      subject: name,
      state: marker.state,
      delayMs: marker.delayMs ?? null,
      sourceOffsets: (marker.evidence ?? []).map(event => event.offset)
    });
  }
  for (const interruption of row.interruptions ?? []) {
    claims.push({
      subject: 'signal-interruption',
      state: interruption.state,
      durationMs: interruption.durationMs ?? null,
      reasonCode: interruption.reasonCode ?? null,
      sourceOffsets: (interruption.evidence ?? []).map(event => event.offset)
    });
  }
  return claims;
}

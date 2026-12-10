import { triage } from '../screening/triage.js';
import { partitionEpochs } from '../reconstruct/epochs.js';
import { assignEvents } from '../screening/schedule.js';
import { FRAME_BYTES } from '../capture/frame.js';
import { requiredSourceOffsets } from './reconcile.js';

const CONTEXT_NEIGHBORS = 2;
const TIER_RANK = { core: 3, chain: 2, 'gap-context': 2, 'boundary-context': 1 };

/**
 * Select exactly the source frames that may leave the sender for the granted
 * sessions.
 *
 * Layers:
 *  1. core    – the deterministic evidence closure that `triage` derives for
 *               each granted screening (observed cues, their clock witnesses,
 *               load/boot mappings, coverage endpoints and notice frames);
 *  2. chain   – every non-action frame (boot/clock/load/unload/heartbeat) of
 *               the canonical reconstruction run that hosts a core anchor,
 *               plus cue samples owned by a granted session. Non-action frames
 *               keep sequence/tick/clock/loading continuity so the recipient
 *               can replay the same pipeline. Cue samples owned by a
 *               non-granted session are never selected, even when they share
 *               the same device and run (the adjacent-switch case);
 *  3. gap     – raw damaged regions and a small number of valid neighboring
 *               frames around decode/reconstruction issues on granted
 *               devices, so corruption and evidence gaps are reviewable.
 *
 * The selection is fail-closed: anything not explicitly admitted is excluded,
 * and the returned ledger is the only frame set the package ever contains.
 */
export async function selectEvidence({ decoded, timeline, report, schedule, scopeIds, slotsById, peekDevice }) {
  const scopeDevices = new Set([...scopeIds].map(id => slotsById.get(id)?.device).filter(Boolean));
  const selected = new Map();

  const recordByOffset = new Map(decoded.records.map(record => [record.offset, record]));
  const deviceRecords = new Map();
  for (const record of decoded.records) {
    const list = deviceRecords.get(record.device) ?? [];
    list.push(record);
    deviceRecords.set(record.device, list);
  }
  for (const list of deviceRecords.values()) list.sort((a, b) => a.offset - b.offset);

  const parts = partitionEpochs(decoded.records);
  const runByOffset = new Map();
  for (const epoch of parts.epochs) {
    epoch.runs.forEach((run, runIndex) => {
      for (const row of run.rows) {
        runByOffset.set(row.offset, {
          device: epoch.device, bootOffset: epoch.offset, runIndex, rows: run.rows
        });
      }
    });
  }

  const { byScreening } = assignEvents(schedule, timeline.events);
  const ownerByOffset = new Map();
  for (const [sessionId, events] of byScreening) {
    for (const event of events) ownerByOffset.set(event.offset, sessionId);
  }

  function admit(offset, { tier, sessionId = null, purposes = [] }) {
    if (!Number.isSafeInteger(offset) || offset < 0) return;
    const record = recordByOffset.get(offset);
    if (!record) {
      throw new Error(`selection references missing decoded frame at offset ${offset}`);
    }
    let entry = selected.get(offset);
    if (!entry) {
      entry = { offset, record, tier, sessionPurposes: new Map(), contextPurposes: [] };
      selected.set(offset, entry);
    }
    if ((TIER_RANK[tier] ?? 0) > (TIER_RANK[entry.tier] ?? 0)) entry.tier = tier;
    if (sessionId) {
      const current = entry.sessionPurposes.get(sessionId) ?? [];
      for (const purpose of purposes) if (!current.includes(purpose)) current.push(purpose);
      entry.sessionPurposes.set(sessionId, current);
    } else {
      for (const purpose of purposes) {
        if (!entry.contextPurposes.includes(purpose)) entry.contextPurposes.push(purpose);
      }
    }
  }

  // Layer 1: the archived investigation closure for every granted session.
  const findings = new Map();
  for (const sessionId of scopeIds) {
    const finding = triage(report, sessionId);
    findings.set(sessionId, finding);
    for (const reference of finding.evidence) {
      admit(reference.offset, {
        tier: 'core', sessionId, purposes: reference.purposes
      });
    }
    // Also admit the complete citation closure of the delivered screening row
    // (notice frames and every clock/load/boot dependency it names).
    const row = report.screenings.find(candidate => candidate.id === sessionId);
    if (row) {
      for (const offset of requiredSourceOffsets(row)) {
        admit(offset, { tier: 'core', sessionId, purposes: ['citation-closure'] });
      }
    }
  }

  // Layer 2 (run-chain completion) runs after gap-context admission so that
  // runs implicated by a documented gap also receive their boot/clock/load
  // chain even when the session has no observed core markers.
  // Layer 3: gap witnesses on devices that host a granted session.
  const gapEntries = [];
  const candidates = [
    ...decoded.issues.map(issue => ({ ...issue, source: 'capture' })),
    ...timeline.issues.map(issue => ({ ...issue, source: 'reconstruction' }))
  ];
  const seenGapKey = new Set();
  for (const issue of candidates) {
    let device = issue.device ?? null;
    if (device === null && typeof peekDevice === 'function' && Number.isSafeInteger(issue.offset)) {
      device = await peekDevice(issue.offset);
    }
    // Fail closed: a gap that cannot be attributed to a granted device is not
    // admitted, because the shared capture may contain another hall's damage.
    if (device === null || !scopeDevices.has(device)) continue;
    const key = `${issue.source}:${issue.code}:${issue.offset}:${issue.length ?? 0}`;
    if (seenGapKey.has(key)) continue;
    seenGapKey.add(key);
    const contextOffsets = contextAroundDevice(device, issue.offset, deviceRecords, runByOffset);
    for (const offset of contextOffsets) {
      admit(offset, { tier: 'gap-context', purposes: ['gap-context'] });
    }
    gapEntries.push({
      source: issue.source,
      code: issue.code,
      offset: issue.offset,
      length: issue.length ?? FRAME_BYTES,
      device,
      contextOffsets,
      details: pickDetails(issue)
    });
  }

  // Complete every canonical run that hosts an admitted frame, filtering cue
  // action records by authorization ownership. Non-action frames keep
  // sequence/tick/clock/loading continuity for package-only replay.
  const expandedRuns = new Set();
  for (const offset of [...selected.keys()].sort((a, b) => a - b)) {
    const run = runByOffset.get(offset);
    if (!run) continue;
    const runKey = `${run.device}:${run.bootOffset}:${run.runIndex}`;
    if (expandedRuns.has(runKey)) continue;
    expandedRuns.add(runKey);
    for (const row of run.rows) {
      if (row.kind !== 'sample') {
        admit(row.offset, { tier: 'chain', purposes: [`support:${row.kind}`] });
        continue;
      }
      const owner = ownerByOffset.get(row.offset);
      if (owner && scopeIds.has(owner)) {
        admit(row.offset, { tier: 'chain', sessionId: owner, purposes: ['cue-chain'] });
      }
      // Cue samples of non-granted sessions (or with unresolved assignment)
      // are deliberately not admitted.
    }
  }

  const frames = [...selected.values()]
    .sort((a, b) => a.offset - b.offset)
    .map(entry => ({
      offset: entry.offset,
      tier: entry.tier,
      record: entry.record,
      purposes: Object.fromEntries(entry.sessionPurposes),
      support: entry.contextPurposes
    }));

  return { frames, gaps: gapEntries, findings };
}

function pickDetails(issue) {
  const details = {};
  for (const key of ['seq', 'first', 'last', 'earlierOffset', 'reason']) {
    if (issue[key] !== undefined) details[key] = issue[key];
  }
  return details;
}

function contextAroundDevice(device, offset, deviceRecords, runByOffset) {
  if (device === null || !Number.isSafeInteger(offset)) return [];
  const list = deviceRecords.get(device);
  if (!list || !list.length) return [];
  let index = list.findIndex(record => record.offset >= offset);
  if (index < 0) index = list.length;
  const offsets = new Set();
  for (let i = Math.max(0, index - CONTEXT_NEIGHBORS);
       i <= Math.min(list.length - 1, index + CONTEXT_NEIGHBORS); i++) {
    offsets.add(list[i].offset);
  }
  // For a gap reported at the first record of a new run, also keep the tail of
  // the preceding run so the missing sequence span is bounded on both sides.
  const atOffset = runByOffset.get(offset);
  if (atOffset) {
    const rows = atOffset.rows;
    const position = rows.findIndex(row => row.offset === offset);
    if (position >= 0) {
      for (let i = Math.max(0, position - CONTEXT_NEIGHBORS);
           i <= Math.min(rows.length - 1, position + CONTEXT_NEIGHBORS); i++) {
        offsets.add(rows[i].offset);
      }
    }
  }
  return [...offsets].sort((a, b) => a - b);
}

import { SCOPE_FORMAT, SESSION_ID_PATTERN, stableJson, sha256 } from './format.js';

const MAX_TEXT = 200;

function optionalText(value, field) {
  if (value === undefined || value === null) return null;
  if (typeof value !== 'string' || value.trim() !== value || value.length === 0 ||
      value.length > MAX_TEXT || /[\u0000-\u001f]/u.test(value)) {
    throw new TypeError(`invalid scope ${field}`);
  }
  return value;
}

/**
 * Parse the handover scope request. The requester names the authorized session
 * ids plus optional duty-channel provenance. Assignment facts are enriched by
 * the packer from the archived plan so the delivered scope is self-checking.
 */
export function readScopeRequest(document) {
  if (!document || typeof document !== 'object' || Array.isArray(document)) {
    throw new TypeError('scope must be a JSON object');
  }
  if (document.version !== 1 || !Array.isArray(document.sessions) ||
      document.sessions.length === 0 || document.sessions.length > 1000) {
    throw new TypeError('scope must contain version 1 and 1–1000 session ids');
  }
  const ids = [];
  const seen = new Set();
  for (const raw of document.sessions) {
    if (typeof raw !== 'string' || !SESSION_ID_PATTERN.test(raw)) {
      throw new TypeError(`invalid authorized session id: ${String(raw)}`);
    }
    if (seen.has(raw)) throw new TypeError(`duplicate authorized session: ${raw}`);
    seen.add(raw);
    ids.push(raw);
  }
  return {
    version: 1,
    sessionIds: ids,
    channel: optionalText(document.channel, 'channel'),
    reference: optionalText(document.reference, 'reference'),
    grantedBy: optionalText(document.grantedBy, 'grantedBy'),
    confirmedBy: optionalText(document.confirmedBy, 'confirmedBy')
  };
}

export function assignmentFromSlot(slot) {
  return {
    id: slot.id,
    venue: slot.venue,
    device: slot.device,
    opensMs: slot.opensMs,
    closesMs: slot.closesMs,
    pictureDueMs: slot.pictureDueMs,
    assistDueMs: slot.assistDueMs,
    assistRequired: slot.assistRequired
  };
}

/**
 * Build the normalized scope document that is stored inside a package. Its
 * exact bytes are digest-bound into the manifest and confirmed out of band.
 */
export function buildScopeDocument(request, slotsById) {
  const assignments = request.sessionIds.map(id => {
    const slot = slotsById.get(id);
    if (!slot) throw new Error(`authorized session is absent from the archived schedule: ${id}`);
    return assignmentFromSlot(slot);
  });
  return {
    format: SCOPE_FORMAT,
    version: 1,
    sessionIds: request.sessionIds,
    assignments,
    channel: request.channel,
    reference: request.reference,
    grantedBy: request.grantedBy,
    confirmedBy: request.confirmedBy
  };
}

export function scopeDocumentBytes(document) {
  return stableJson(document);
}

export function scopeDigestOf(bytes) {
  return sha256(bytes);
}

export function readScopeDocument(bytes) {
  let document;
  try {
    document = JSON.parse(bytes.toString('utf8'));
  } catch (error) {
    throw new Error(`invalid scope JSON: ${error.message}`, { cause: error });
  }
  if (!document || document.format !== SCOPE_FORMAT || document.version !== 1 ||
      !Array.isArray(document.sessionIds) || !document.sessionIds.length ||
      !Array.isArray(document.assignments) ||
      document.assignments.length !== document.sessionIds.length) {
    throw new TypeError('invalid package scope document');
  }
  const ids = new Set();
  for (const assignment of document.assignments) {
    if (!assignment || !SESSION_ID_PATTERN.test(assignment.id) || ids.has(assignment.id)) {
      throw new TypeError('invalid package scope assignment');
    }
    ids.add(assignment.id);
    if (assignment.id !== document.sessionIds[document.assignments.indexOf(assignment)]) {
      throw new TypeError('scope session id/assignment order mismatch');
    }
  }
  if (new Set(document.sessionIds).size !== document.sessionIds.length) {
    throw new TypeError('duplicate scope session ids');
  }
  return document;
}

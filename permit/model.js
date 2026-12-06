import { locate, pathShape } from '../config/network.js';
import {
  aligned, array, digest, ensure, lex, object, token, unique,
} from '../config/values.js';
import { contractViolations, ranges } from '../policy/intervals.js';
import { loadPolicy } from '../policy/rules.js';

export const PERMIT_VERSION = 1;
export const PERMIT_ID_PATTERN = /^[a-z][a-z0-9-]{0,63}$/;
export const ACTOR_PATTERN = /^[a-z][a-z0-9-]{0,39}$/;
export const REFERENCE_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:/ -]{0,63}$/;
export const MAX_PERMIT_SPAN_MS = 30 * 24 * 60 * 60_000;
export const MAX_TEXT = 200;

export function permitId(value) {
  ensure(typeof value === 'string' && PERMIT_ID_PATTERN.test(value), 'identifier',
    'permit id must be a lowercase identifier of 1..64 characters');
  return value;
}

export function actor(value, field = 'actor') {
  ensure(typeof value === 'string' && ACTOR_PATTERN.test(value), 'identifier',
    `${field} must be a lowercase local record identifier of 1..40 characters`);
  return value;
}

export function businessReference(value, field) {
  ensure(typeof value === 'string' && REFERENCE_PATTERN.test(value.trim()) && value.trim().length <= 64,
    'reference', `${field} must be a business reference of 1..64 characters`);
  return value.trim();
}

function note(value, field, required = true) {
  if (value === undefined || value === null) {
    ensure(!required, 'shape', `${field} is required`);
    return null;
  }
  ensure(typeof value === 'string' && value.trim().length >= 1 && value.length <= MAX_TEXT,
    'text', `${field} must be 1..${MAX_TEXT} characters`);
  return value.trim();
}

function devices(raw, scope, network) {
  if (raw === undefined || raw === null) {
    return null;
  }
  object(raw, ['source', 'target'], 'devices');
  const check = (addresses, zone) => unique(array(addresses, 1, 16, 'device addresses')
    .map((address) => {
      ensure(typeof address === 'string', 'ipv4', 'Device address must be an IPv4 string');
      const located = locate(network, address);
      ensure(located === zone, 'device_scope',
        `Device ${address} is not inside the ${zone} zone scope`);
      return address;
    }), (address) => address, 'device addresses');
  return { source: check(raw.source, scope.source), target: check(raw.target, scope.target) };
}

// Validates the immutable request document and returns its canonical form.
const PERMIT_REQUIRED_FIELDS = ['version', 'site', 'id', 'plan', 'applicant', 'scope', 'validFrom', 'validThrough'];
const PERMIT_ALLOWED_FIELDS = new Set([...PERMIT_REQUIRED_FIELDS, 'reason', 'order', 'devices']);

export function loadPermitDocument(raw, network) {
  ensure(raw && typeof raw === 'object' && !Array.isArray(raw), 'shape', 'Permit request must be a JSON object');
  for (const key of PERMIT_REQUIRED_FIELDS) {
    ensure(Object.hasOwn(raw, key), 'shape', `Permit request requires exactly the field ${key}`);
  }
  for (const key of Object.keys(raw)) {
    ensure(PERMIT_ALLOWED_FIELDS.has(key), 'shape', `Unknown permit field: ${key}`);
  }
  ensure(raw.version === PERMIT_VERSION, 'version', 'Expected temporary permit version 1');
  ensure(raw.site === network.document.site, 'wrong_site', 'Permit belongs to another site');
  const id = permitId(raw.id);
  const plan = token(raw.plan, 'plan id');
  const applicant = actor(raw.applicant, 'applicant');
  const scope = pathShape(raw.scope, network.zones);
  const validFrom = aligned(raw.validFrom, 'validFrom');
  const validThrough = aligned(raw.validThrough, 'validThrough');
  ensure(validThrough > validFrom, 'permit_window', 'validThrough must be after validFrom');
  ensure(validThrough - validFrom <= MAX_PERMIT_SPAN_MS, 'permit_window',
    'A temporary permit may span at most 30 days');
  const reason = note(raw.reason ?? null, 'reason', false) ?? '';
  const order = raw.order === undefined || raw.order === null
    ? null : businessReference(raw.order, 'order');
  const pins = devices(raw.devices, scope, network);
  const doc = {
    version: PERMIT_VERSION, site: raw.site, id, plan, applicant,
    order, reason, scope, devices: pins, validFrom, validThrough,
  };
  return { doc, digest: digest(JSON.stringify(doc)) };
}

// A permit behaves as a single-rule allow overlay for static assessment only;
// it is never stored as a policy and never touches the approved baseline.
export function permitOverlay(doc, network) {
  return loadPolicy({
    version: 1, site: doc.site, id: `permit-${doc.id}`,
    rules: [{ id: doc.id, action: 'allow', path: doc.scope }],
  }, network);
}

function mergeSegments(segments) {
  const merged = [];
  for (const segment of segments) {
    const before = merged.at(-1);
    if (before && before.ports[1] + 1 === segment.ports[0]
      && before.decision.action === segment.decision.action
      && before.decision.rule === segment.decision.rule) {
      before.ports[1] = segment.ports[1];
    } else {
      merged.push({ ports: [...segment.ports], decision: { ...segment.decision } });
    }
  }
  return merged;
}

// Independent, server-side safety assessment. Approval calls this again inside
// the transaction so an applicant declaration can never be the sole basis.
// A permit is a time-bounded allow overlay on top of the approved plan: it can
// only be rejected for relaxing a mandatory *forbidden* isolation boundary. The
// baseline already satisfies every required contract and the overlay never
// removes baseline rules, so required contracts are not re-adjudicated here.
export function assessPermit(network, planPolicy, loaded) {
  const { doc, digest: requestDigest } = loaded;
  const overlay = permitOverlay(doc, network);
  const boundaryViolations = contractViolations(network, overlay.engine)
    .filter((violation) => violation.expected === 'deny')
    .map((violation) => ({
      contract: violation.contract,
      kind: network.document.contracts.find((item) => item.id === violation.contract)?.kind ?? 'forbidden',
      path: violation.path,
      expected: violation.expected,
      actual: violation.actual,
    }));
  const segments = mergeSegments(ranges(doc.scope, [planPolicy.engine],
    doc.scope.ports[0], doc.scope.ports[1])
    .map(({ ports, decisions: [decision] }) => ({ ports, decision })));
  const baseline = {
    policy: planPolicy.doc.id,
    digest: planPolicy.digest,
    segments,
    newlyOpened: segments.filter((segment) => segment.decision.action === 'deny')
      .map((segment) => segment.ports),
    alreadyAllowed: segments.filter((segment) => segment.decision.action === 'allow')
      .map((segment) => segment.ports),
  };
  const boundary = { compliant: boundaryViolations.length === 0, violations: boundaryViolations };
  const assessment = {
    kind: 'temporary-permit-check',
    requestDigest,
    permit: doc.id,
    site: network.document.site,
    networkDigest: network.digest,
    plan: { id: planPolicy.doc.id, digest: planPolicy.digest },
    scope: doc.scope,
    devices: doc.devices,
    window: { from: doc.validFrom, through: doc.validThrough },
    boundary,
    baseline,
  };
  return { assessment, digest: digest(JSON.stringify(assessment)) };
}

export function extensionDeadline(permit, extensions) {
  let deadline = permit.valid_through;
  for (const extension of extensions ?? []) {
    if (extension.status === 'approved' && extension.final_through > deadline) {
      deadline = extension.final_through;
    }
  }
  return deadline;
}

export function approvedExtensions(extensions) {
  return (extensions ?? []).filter((item) => item.status === 'approved')
    .sort((a, b) => a.seq - b.seq);
}

// Phase intervals a handover can explain: the grant window itself and, when an
// explicit wrap-up extension was approved, the conditional tail.
export function phaseWindows(permit, extensions) {
  const phases = [{
    name: 'validity', label: '授权有效期', from: permit.valid_from, through: permit.valid_through,
    basis: null,
  }];
  const wrap = approvedExtensions(extensions).at(-1);
  if (wrap && wrap.final_through > permit.valid_through) {
    phases.push({
      name: 'wrap-up', label: '有条件收尾期', from: permit.valid_through, through: wrap.final_through,
      basis: {
        extensionSeq: wrap.seq, operator: wrap.approver, at: wrap.decided_at,
        reason: wrap.reason, order: wrap.order_ref, basis: wrap.decision_basis,
      },
    });
  }
  return phases;
}

export function permitPhase(permit, extensions, now) {
  if (permit.status === 'requested') {
    return 'pending-approval';
  }
  if (permit.status === 'withdrawn') {
    return 'withdrawn';
  }
  if (permit.status === 'closed') {
    return 'closed';
  }
  if (now < permit.valid_from) {
    return 'not-started';
  }
  const deadline = extensionDeadline(permit, extensions);
  if (now >= deadline) {
    return 'expired';
  }
  if (now >= permit.valid_through && approvedExtensions(extensions).length) {
    return 'wrap-up';
  }
  return 'active';
}

export function slotPhase(grant, extensions, slot) {
  const through = grant.validThrough ?? grant.valid_through;
  if (slot >= through && (extensions ?? []).some((extension) => extension.status === 'approved')) {
    return 'wrap-up';
  }
  return 'validity';
}

// A normalized, serializable grant snapshot used by review attribution and by
// offline packet verification.
export function normalizeGrant(row, extensions) {
  const doc = JSON.parse(row.document);
  return {
    id: row.id,
    digest: row.digest,
    status: row.status,
    path: doc.scope,
    devices: doc.devices ?? null,
    planId: row.plan_id,
    planDigest: row.plan_digest,
    applicant: row.applicant,
    validFrom: row.valid_from,
    validThrough: row.valid_through,
    effectiveThrough: extensionDeadline(row, extensions),
    withdrawnAt: row.withdrawn_at ?? null,
    closedAt: row.closed_at ?? null,
    extensions: (extensions ?? []).map((item) => ({
      seq: item.seq, status: item.status, requestedThrough: item.requested_through,
      finalThrough: item.final_through, requestedAt: item.requested_at, decidedAt: item.decided_at,
      applicant: item.applicant, approver: item.approver, reason: item.reason,
      order: item.order_ref, basis: item.decision_basis,
    })),
  };
}

// Grants that could authorize traffic in a closed observation minute [slot, slot+60s).
// A closed (exited) permit still explains earlier traffic; a withdrawal cuts
// off minutes starting at or after the withdrawal instant. Only an approved
// grant (including one later closed/withdrawn) ever authorizes traffic.
export function coveringGrants(grants, slot) {
  return grants.filter((grant) => {
    if (!['approved', 'closed', 'withdrawn'].includes(grant.status)) {
      return false;
    }
    if (grant.validFrom > slot || slot >= grant.effectiveThrough) {
      return false;
    }
    if (grant.withdrawnAt !== null && slot >= grant.withdrawnAt) {
      return false;
    }
    return true;
  });
}

export function grantMatchesFlow(grant, flow) {
  const { path, devices } = grant;
  if (flow.sourceZone !== path.source || flow.targetZone !== path.target ||
    flow.protocol !== path.protocol) {
    return false;
  }
  if (flow.port < path.ports[0] || flow.port > path.ports[1]) {
    return false;
  }
  if (devices) {
    if (!devices.source.includes(flow.source) || !devices.target.includes(flow.target)) {
      return false;
    }
  }
  return true;
}

// Grants currently in force at an instant for live trace/handover views.
export function currentGrants(grants, now) {
  return grants.filter((grant) => grant.status === 'approved' &&
    grant.validFrom <= now && now < grant.effectiveThrough &&
    !(grant.withdrawnAt !== null && grant.withdrawnAt <= now));
}

export function sortGrants(grants) {
  return [...grants].sort((a, b) => lex(a.id, b.id));
}

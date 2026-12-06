import { locate } from '../config/network.js';
import { aligned, digest, ensure, hex, token } from '../config/values.js';
import { appendEvent, installation } from '../persistence/database.js';
import {
  actor, assessPermit, businessReference, currentGrants, extensionDeadline,
  grantMatchesFlow, loadPermitDocument, normalizeGrant, permitId, permitPhase,
  phaseWindows, sortGrants, slotPhase,
} from '../permit/model.js';
import { activeNetwork, readPolicy } from './workflow.js';

function text(value, field, { required = true, max = 200 } = {}) {
  if (value === undefined || value === null || value === '') {
    ensure(!required, 'shape', `${field} is required`);
    return null;
  }
  ensure(typeof value === 'string' && value.trim().length >= 1 && value.length <= max,
    'text', `${field} must be 1..${max} characters`);
  return value.trim();
}

function getPermitRow(q, id) {
  const row = q.get('SELECT * FROM permits WHERE id = ?', id);
  ensure(row, 'permit_missing', `Temporary permit ${id} is not registered`);
  return row;
}

function extensionRows(q, permitId) {
  return q.all('SELECT * FROM permit_extensions WHERE permit_id = ? ORDER BY seq', permitId);
}

function extensionView(row) {
  return {
    seq: row.seq, status: row.status, digest: row.digest,
    requestedAt: row.requested_at, applicant: row.applicant, reason: row.reason,
    order: row.order_ref, requestedThrough: row.requested_through,
    decidedAt: row.decided_at, approver: row.approver, basis: row.decision_basis,
    finalThrough: row.final_through,
  };
}

function eventKinds(q, id) {
  return q.all("SELECT kind FROM events WHERE subject = ? AND kind LIKE 'permit-%' ORDER BY id", id)
    .map((row) => row.kind);
}

export function summarizePermit(q, row, now) {
  const extensions = extensionRows(q, row.id);
  const doc = JSON.parse(row.document);
  return {
    id: row.id,
    digest: row.digest,
    status: row.status,
    phase: permitPhase(row, extensions, now),
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    site: row.site,
    networkDigest: row.network_digest,
    plan: { id: row.plan_id, digest: row.plan_digest },
    applicant: row.applicant,
    order: row.order_ref,
    reason: row.reason,
    scope: doc.scope,
    devices: doc.devices ?? null,
    window: { from: row.valid_from, through: row.valid_through },
    effectiveDeadline: extensionDeadline(row, extensions),
    phases: phaseWindows(row, extensions),
    extensions: extensions.map(extensionView),
    approval: row.approved_at === null ? null : {
      at: row.approved_at, operator: row.approver, basis: row.approval_basis,
      checkDigest: row.check_digest, decisionDigest: row.approval_digest,
    },
    exit: row.status === 'withdrawn' ? {
      kind: 'withdrawn', at: row.withdrawn_at, reason: row.withdraw_reason,
    } : row.status === 'closed' ? {
      kind: 'closed', at: row.closed_at, note: row.close_note,
    } : null,
    evidence: { audit: `permit-audit --id ${row.id}`, eventKinds: eventKinds(q, row.id) },
  };
}

function phaseNotes(record) {
  const scope = record.scope;
  const endpoint = `${scope.source} → ${scope.target} ${scope.protocol} port ${scope.ports[0]}` +
    (scope.ports[0] === scope.ports[1] ? '' : `-${scope.ports[1]}`);
  const notes = [];
  for (const phase of record.phases) {
    const tail = phase.name === 'wrap-up'
      ? `；该收尾延期由 ${phase.basis.operator} 于 ${phase.basis.at} 批准（依据：${phase.basis.basis}，事件序号 ${phase.basis.extensionSeq}），最后截止 ${phase.through}`
      : '';
    notes.push(`临时许可 ${record.id} 对 ${endpoint} 的放行仅在${phase.label} [${phase.from}, ${phase.through}) 内有效${tail}；` +
      '它是带时间窗的独立叠加授权，不写入永久基准，到期或撤回后不得据此领取新的移交放行。');
  }
  if (record.status === 'withdrawn') {
    notes.push(`许可 ${record.id} 已于 ${record.exit.at} 提前撤回（${record.exit.reason || '未注明原因'}），撤回前的签收证据仍可通过 permit-audit 核对。`);
  }
  if (record.status === 'closed') {
    notes.push(`许可 ${record.id} 已于 ${record.exit.at} 登记退出收尾（${record.exit.note || '未注明备注'}），其审批与收尾依据仍可通过 permit-audit 核对。`);
  }
  return notes;
}

// All non-requested grants as pinned, serializable context for reviews.
export function loadReviewGrants(q) {
  const rows = q.all('SELECT * FROM permits ORDER BY created_at, id');
  return sortGrants(rows.map((row) => normalizeGrant(row, extensionRows(q, row.id))));
}

export function permitRequest(q, raw, now) {
  const state = installation(q);
  const network = activeNetwork(state);
  const loaded = loadPermitDocument(raw, network);
  const { doc, digest: requestDigest } = loaded;
  ensure(doc.plan === state.active, 'plan_mismatch',
    `Permit must correspond to the currently valid plan ${state.active}`);
  ensure(!q.get('SELECT 1 FROM permits WHERE id = ?', doc.id), 'permit_exists',
    'A permit with this id already exists');
  const active = readPolicy(q, network, state.active);
  const { digest: checkDigest, assessment } = assessPermit(network, active, loaded);
  q.run(`INSERT INTO permits (
      id, digest, document, site, network_digest, plan_id, plan_digest, applicant,
      order_ref, reason, status, valid_from, valid_through, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'requested', ?, ?, ?, ?)`,
    doc.id, requestDigest, JSON.stringify(doc), doc.site, network.digest,
    doc.plan, active.digest, doc.applicant, doc.order, doc.reason,
    doc.validFrom, doc.validThrough, now, now);
  appendEvent(q, now, 'permit-requested', doc.id, {
    digest: requestDigest, plan: doc.plan, planDigest: active.digest,
    applicant: doc.applicant, order: doc.order, scope: doc.scope, devices: doc.devices,
    window: { from: doc.validFrom, through: doc.validThrough },
    check: checkDigest, boundaryCompliant: assessment.boundary.compliant,
  });
  return {
    id: doc.id, digest: requestDigest, status: 'requested',
    check: checkDigest, boundaryCompliant: assessment.boundary.compliant,
    boundaryViolations: assessment.boundary.violations,
    plan: { id: doc.plan, digest: active.digest },
    window: { from: doc.validFrom, through: doc.validThrough },
  };
}

export function permitCheck(q, selection, now) {
  const state = installation(q);
  const network = activeNetwork(state);
  if (selection.input !== undefined && selection.input !== null) {
    const loaded = loadPermitDocument(selection.input, network);
    const active = readPolicy(q, network, state.active);
    const { assessment, digest } = assessPermit(network, active, loaded);
    return { mode: 'document', id: loaded.doc.id, digest, assessment };
  }
  const id = permitId(selection.id);
  const row = getPermitRow(q, id);
  const doc = JSON.parse(row.document);
  ensure(digest(JSON.stringify(doc)) === row.digest, 'permit_integrity', 'Stored permit document failed consistency check');
  const plan = readPolicy(q, network, row.plan_id);
  ensure(plan.digest === row.plan_digest, 'permit_integrity', 'Bound plan digest differs from the permit record');
  const { assessment, digest: checkDigest } = assessPermit(network, plan, { doc, digest: row.digest });
  const extensions = extensionRows(q, id);
  return {
    mode: 'stored', id, status: row.status, phase: permitPhase(row, extensions, now),
    digest: checkDigest, assessment,
  };
}

function approvalEvent(q, id) {
  const row = q.get(`SELECT id, time, details FROM events
    WHERE kind = 'permit-approved' AND subject = ? ORDER BY id DESC LIMIT 1`, id);
  return row ? { id: row.id, time: row.time, facts: JSON.parse(row.details) } : null;
}

export function permitApprove(q, input, now) {
  const id = permitId(input.id);
  const operator = actor(input.operator, 'operator');
  const basis = text(input.basis ?? input['business-basis'] ?? input.reason, 'basis');
  const expectedPlan = input.expects ? token(input.expects, 'expects') : null;
  const suppliedCheck = input.check ? hex(input.check, 'check digest') : null;
  const row = getPermitRow(q, id);
  const prior = approvalEvent(q, id);
  if (row.status === 'approved') {
    ensure(prior, 'permit_integrity', 'Approved permit has no approval event');
    ensure(prior.facts.operator === operator && prior.facts.basis === basis,
      'approval_conflict', 'Permit was already approved with different approval facts');
    if (suppliedCheck) {
      ensure(suppliedCheck === row.check_digest, 'check_stale', 'Check digest does not match the recorded assessment');
    }
    return {
      id, digest: row.digest, status: 'approved', duplicate: true,
      check: row.check_digest, decision: row.approval_digest,
      approval: { event: prior.id, at: row.approved_at, operator: row.approver, basis: row.approval_basis },
    };
  }
  ensure(row.status === 'requested', 'permit_state', `Permit is ${row.status}; only a requested permit can be approved`);
  const state = installation(q);
  const network = activeNetwork(state);
  ensure(row.network_digest === network.digest, 'permit_network', 'Permit belongs to another network context');
  ensure(state.active === row.plan_id, 'plan_changed',
    `Permit references plan ${row.plan_id} but the currently valid plan is ${state.active}`);
  if (expectedPlan) {
    ensure(expectedPlan === state.active, 'active_changed', '--expects does not match the currently valid plan');
  }
  const active = readPolicy(q, network, state.active);
  ensure(active.digest === row.plan_digest, 'plan_integrity', 'Bound plan policy failed its digest check');
  const doc = JSON.parse(row.document);
  const { assessment, digest: checkDigest } = assessPermit(network, active, { doc, digest: row.digest });
  ensure(assessment.boundary.compliant, 'permit_boundary',
    `Permit scope overlaps a mandatory isolation boundary: ${JSON.stringify(assessment.boundary.violations)}`);
  if (suppliedCheck) {
    ensure(suppliedCheck === checkDigest, 'check_stale',
      'Permit check digest is stale or for a different document; run permit-check again');
  }
  ensure(row.valid_through > now, 'permit_expired', 'Permit validity window has ended before approval');
  const decisionDigest = digest(JSON.stringify({
    kind: 'permit-approval', permit: id, request: row.digest, check: checkDigest,
    plan: { id: row.plan_id, digest: row.plan_digest }, operator, basis, at: now,
  }));
  q.run(`UPDATE permits SET status = 'approved', approved_at = ?, approver = ?, check_digest = ?,
      approval_digest = ?, approval_basis = ?, updated_at = ? WHERE id = ?`,
    now, operator, checkDigest, decisionDigest, basis, now, id);
  appendEvent(q, now, 'permit-approved', id, {
    digest: row.digest, check: checkDigest, decision: decisionDigest,
    plan: { id: row.plan_id, digest: row.plan_digest }, operator, basis,
    scope: doc.scope, window: { from: row.valid_from, through: row.valid_through },
  });
  const event = approvalEvent(q, id);
  return {
    id, digest: row.digest, status: 'approved', duplicate: false,
    check: checkDigest, decision: decisionDigest, assessment,
    approval: { event: event?.id ?? null, at: now, operator, basis },
  };
}

export function permitExtensionRequest(q, input, now) {
  const id = permitId(input.id);
  const through = aligned(input.through, 'requestedThrough');
  const applicant = actor(input.applicant, 'applicant');
  const reason = text(input.reason, 'extension reason');
  const order = input.order ? businessReference(input.order, 'order') : null;
  const row = getPermitRow(q, id);
  ensure(row.status === 'approved', 'permit_state', 'Only an approved permit can request a wrap-up extension');
  const extensions = extensionRows(q, id);
  ensure(!extensions.some((item) => item.status === 'requested'), 'extension_pending',
    'A wrap-up extension request is already awaiting approval');
  const deadline = extensionDeadline(row, extensions);
  ensure(through > deadline, 'extension_window', 'Final deadline must be later than the current deadline');
  ensure(through <= row.valid_from + 30 * 24 * 60 * 60_000, 'extension_window',
    'Extended permit span may not exceed 30 days from its validity start');
  const seq = extensions.length + 1;
  const extensionDigest = digest(JSON.stringify({
    permit: id, seq, through, applicant, reason, order,
  }));
  q.run(`INSERT INTO permit_extensions (
      permit_id, seq, requested_at, applicant, reason, order_ref, requested_through, status, digest
    ) VALUES (?, ?, ?, ?, ?, ?, ?, 'requested', ?)`,
    id, seq, now, applicant, reason, order, through, extensionDigest);
  appendEvent(q, now, 'permit-extension-requested', id, {
    seq, digest: extensionDigest, through, applicant, reason, order,
  });
  return {
    permit: id, seq, digest: extensionDigest, status: 'requested',
    requestedThrough: through, applicant, reason, order,
  };
}

function wrapEvent(q, id, seq) {
  const row = q.get(`SELECT id, time, details FROM events
    WHERE kind = 'permit-wrap-approved' AND subject = ? ORDER BY id DESC LIMIT 1`, id);
  if (!row) {
    return null;
  }
  const facts = JSON.parse(row.details);
  return facts.seq === seq ? { id: row.id, time: row.time, facts } : null;
}

export function permitExtensionApprove(q, input, now) {
  const id = permitId(input.id);
  const seq = Number.isSafeInteger(input.seq) && input.seq >= 1 ? input.seq : null;
  ensure(seq !== null, 'integer', 'extension seq must be a positive integer');
  const operator = actor(input.operator, 'approver');
  const basis = text(input.basis ?? input['business-basis'] ?? input.decision, 'basis');
  const row = getPermitRow(q, id);
  const extension = q.get('SELECT * FROM permit_extensions WHERE permit_id = ? AND seq = ?', id, seq);
  ensure(extension, 'extension_missing', `Extension ${seq} for permit ${id} is not registered`);
  if (extension.status === 'approved') {
    ensure(extension.approver === operator && extension.decision_basis === basis,
      'approval_conflict', 'Wrap-up extension was already approved with different approval facts');
    const event = wrapEvent(q, id, seq);
    return {
      permit: id, seq, status: 'approved', duplicate: true,
      finalThrough: extension.final_through, decision: null,
      approval: { event: event?.id ?? null, at: extension.decided_at, operator, basis },
    };
  }
  ensure(extension.status === 'requested', 'permit_state', `Extension ${seq} is ${extension.status}`);
  // The scope and isolation boundary are re-checked against the immutable plan
  // record the permit was granted against; later plan changes do not rewrite it.
  const state = installation(q);
  const network = activeNetwork(state);
  const plan = readPolicy(q, network, row.plan_id);
  ensure(plan.digest === row.plan_digest, 'permit_integrity', 'Bound plan policy failed its digest check');
  const doc = JSON.parse(row.document);
  const { assessment } = assessPermit(network, plan, { doc, digest: row.digest });
  ensure(assessment.boundary.compliant, 'permit_boundary',
    `Extension scope violates a mandatory isolation boundary: ${JSON.stringify(assessment.boundary.violations)}`);
  q.run(`UPDATE permit_extensions SET status = 'approved', decided_at = ?, approver = ?,
      decision_basis = ?, final_through = requested_through WHERE permit_id = ? AND seq = ?`,
    now, operator, basis, id, seq);
  const decisionDigest = digest(JSON.stringify({
    kind: 'permit-wrap-approval', permit: id, seq, finalThrough: extension.requested_through,
    operator, basis, at: now,
  }));
  appendEvent(q, now, 'permit-wrap-approved', id, {
    seq, extensionDigest: extension.digest, decision: decisionDigest,
    finalThrough: extension.requested_through, operator, basis,
    reason: extension.reason, order: extension.order_ref,
  });
  const event = wrapEvent(q, id, seq);
  return {
    permit: id, seq, status: 'approved', duplicate: false,
    finalThrough: extension.requested_through, decision: decisionDigest,
    approval: { event: event?.id ?? null, at: now, operator, basis },
  };
}

export function permitWithdraw(q, input, now) {
  const id = permitId(input.id);
  const operator = actor(input.operator, 'operator');
  const reason = text(input.reason ?? input.note, 'reason', { required: false });
  const row = getPermitRow(q, id);
  ensure(row.status === 'requested' || row.status === 'approved', 'permit_state',
    `Permit is ${row.status}; withdrawal only applies to requested or approved permits`);
  const stage = row.status;
  q.run(`UPDATE permits SET status = 'withdrawn', withdrawn_at = ?, withdraw_reason = ?, updated_at = ?
    WHERE id = ?`, now, reason, now, id);
  appendEvent(q, now, 'permit-withdrawn', id, { stage, operator, reason, at: now });
  return { id, status: 'withdrawn', stage, at: now, operator, reason };
}

export function permitClose(q, input, now) {
  const id = permitId(input.id);
  const operator = input.operator ? actor(input.operator, 'operator') : null;
  const note = text(input.note ?? input.reason, 'note', { required: false });
  const row = getPermitRow(q, id);
  ensure(row.status === 'approved', 'permit_state',
    `Permit is ${row.status}; only an approved permit can be closed after exit`);
  q.run(`UPDATE permits SET status = 'closed', closed_at = ?, close_note = ?, updated_at = ? WHERE id = ?`,
    now, note, now, id);
  appendEvent(q, now, 'permit-closed', id, { operator, note, at: now });
  return { id, status: 'closed', at: now, operator, note };
}

export function permitList(q, filter = {}, now) {
  const status = filter.status ?? null;
  if (status !== null) {
    ensure(['requested', 'approved', 'withdrawn', 'closed'].includes(status), 'choice',
      'status must be requested, approved, withdrawn or closed');
  }
  const phase = filter.phase ?? null;
  const rows = q.all('SELECT * FROM permits ORDER BY created_at, id');
  let permits = rows.map((row) => summarizePermit(q, row, now));
  if (status) {
    permits = permits.filter((item) => item.status === status);
  }
  if (phase) {
    ensure(['pending-approval', 'not-started', 'active', 'wrap-up', 'expired', 'withdrawn', 'closed']
      .includes(phase), 'choice', 'Unknown permit phase');
    permits = permits.filter((item) => item.phase === phase);
  }
  return { now, count: permits.length, permits };
}

export function permitShow(q, id, now) {
  const permitIdValue = permitId(id);
  const row = getPermitRow(q, permitIdValue);
  const extensions = extensionRows(q, permitIdValue);
  const doc = JSON.parse(row.document);
  ensure(digest(JSON.stringify(doc)) === row.digest, 'permit_integrity',
    'Stored permit document does not match its digest');
  for (const extension of extensions) {
    const expected = digest(JSON.stringify({
      permit: extension.permit_id, seq: extension.seq, through: extension.requested_through,
      applicant: extension.applicant, reason: extension.reason, order: extension.order_ref,
    }));
    ensure(expected === extension.digest, 'permit_integrity',
      `Extension ${extension.seq} document failed its digest check`);
  }
  const state = installation(q);
  const network = activeNetwork(state);
  ensure(row.network_digest === network.digest, 'permit_network', 'Permit network context differs');
  const plan = readPolicy(q, network, row.plan_id);
  ensure(plan.digest === row.plan_digest, 'permit_integrity', 'Bound plan policy failed its digest check');
  const events = q.all(
    "SELECT id, time, kind, subject, details FROM events WHERE subject = ? AND kind LIKE 'permit-%' ORDER BY id",
    permitIdValue)
    .map((event) => ({ ...event, details: JSON.parse(event.details) }));
  return {
    id: permitIdValue, consistent: true,
    permit: summarizePermit(q, row, now),
    document: doc,
    extensions: extensions.map(extensionView),
    events,
  };
}

export function permitBriefing(q, now) {
  const rows = q.all('SELECT * FROM permits ORDER BY created_at, id');
  const records = rows.map((row) => summarizePermit(q, row, now));
  const pendingRequests = [];
  const upcoming = [];
  const authorized = [];
  const settled = [];
  for (const record of records) {
    if (record.status === 'requested') {
      pendingRequests.push({
        kind: 'permit-request', id: record.id, applicant: record.applicant,
        order: record.order, reason: record.reason, scope: record.scope,
        window: record.window, createdAt: record.createdAt,
      });
    }
    for (const extension of record.extensions) {
      if (extension.status === 'requested') {
        pendingRequests.push({
          kind: 'extension-request', permit: record.id, seq: extension.seq,
          applicant: extension.applicant, reason: extension.reason, order: extension.order,
          requestedThrough: extension.requestedThrough, requestedAt: extension.requestedAt,
        });
      }
    }
    if (record.status === 'requested') {
      continue;
    }
    if (record.status === 'withdrawn' || record.status === 'closed') {
      settled.push(record);
    } else if (record.phase === 'not-started') {
      upcoming.push(record);
    } else if (record.phase === 'active' || record.phase === 'wrap-up') {
      authorized.push(record);
    } else {
      // Approved but past its final deadline (no live authorization).
      settled.push(record);
    }
  }
  const notes = records.flatMap(phaseNotes);
  return {
    version: 1,
    generatedAt: now,
    counts: {
      total: records.length,
      pendingRequests: pendingRequests.length,
      upcoming: upcoming.length,
      authorized: authorized.length,
      settled: settled.length,
    },
    pendingRequests,
    upcoming,
    authorized,
    settled,
    permits: records,
    phaseNotes: notes,
  };
}

// Live overlay matches for `trace`: only grants currently in force at `now`.
export function permitOverlayForFlow(q, input, now) {
  const state = installation(q);
  const network = activeNetwork(state);
  const sourceZone = locate(network, input.source);
  const targetZone = locate(network, input.target);
  if (!sourceZone || !targetZone || sourceZone === targetZone) {
    return [];
  }
  const flow = {
    source: sourceZone, target: targetZone, protocol: input.protocol, port: input.port,
    sourceIp: input.source, targetIp: input.target,
  };
  const grants = loadReviewGrants(q);
  return currentGrants(grants, now)
    .filter((grant) => grantMatchesFlow(grant, {
      sourceZone: flow.source, targetZone: flow.target, protocol: flow.protocol,
      port: flow.port, source: flow.sourceIp, target: flow.targetIp,
    }))
    .map((grant) => ({
      id: grant.id,
      digest: grant.digest,
      source: 'temporary-permit',
      action: 'allow',
      rule: grant.id,
      phase: now >= grant.validThrough ? slotPhase(grant, grant.extensions, grant.validThrough)
        : 'validity',
      interval: { from: grant.validFrom, through: grant.effectiveThrough },
      plan: { id: grant.planId, digest: grant.planDigest },
      devices: grant.devices,
    }));
}

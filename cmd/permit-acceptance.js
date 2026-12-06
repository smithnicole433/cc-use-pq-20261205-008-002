import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';

// End-to-end rehearsal for temporary maintenance permits (pq-20261205-008-002).
// Drives the real CLI entry with a fixed synthetic clock via --now, so the
// whole 发起 -> 审批 -> 临近截止 -> 收尾批准 -> 退出 chain is reproducible.
const directory = mkdtempSync(join(tmpdir(), 'heat-permit-accept-'));
const database = join(directory, 'permit.sqlite');
const keys = generateKeyPairSync('ed25519');
const keyFile = join(directory, 'synthetic-key.pem');
writeFileSync(keyFile, keys.privateKey.export({ format: 'pem', type: 'pkcs8' }), { mode: 0o600 });

const M = 1_800_000_000_000; // minute-aligned synthetic UTC millis
const MIN = 60_000;
const site = 'river-cluster';

const T_INIT = M;
const T_REQ = M + 10_000;
const T_APP = M + 30_000;
const T_NEA = M + 70_000;
const T_EXT = M + 75_000;
const T_SUB1 = M + 60_000;
const T_SUB2 = M + 120_000;
const T_HO1 = M + 130_000;
const T_WD_B = M + 200_000;
const T_CLOSE_A = M + 230_000;
const T_HO2 = M + 260_000;
const T_STAGE = M + 300_000;
const T_REV = M + 310_000;

const network = {
  site, version: 1,
  zones: [
    { id: 'relay', networks: ['192.0.2.0/28'] },
    { id: 'desk', networks: ['198.51.100.0/28'] },
    { id: 'admin', networks: ['203.0.113.0/28'] },
  ],
  collectors: [{ id: 'collector', zone: 'relay',
    publicKey: keys.publicKey.export({ format: 'der', type: 'spki' }).toString('base64') }],
  contracts: [
    { id: 'required-uplink', kind: 'required',
      path: { source: 'relay', target: 'desk', protocol: 'tcp', ports: [4100, 4102] }, minimum: 2 },
    { id: 'no-admin-ingress', kind: 'forbidden',
      path: { source: 'admin', target: 'relay', protocol: 'tcp', ports: [1000, 9999] }, minimum: 0 },
  ],
};

const baselinePolicy = {
  site, version: 1, id: 'baseline',
  rules: [{ id: 'dispatch', action: 'allow',
    path: { source: 'relay', target: 'desk', protocol: 'tcp', ports: [4100, 4102] } }],
};

const permitA = {
  version: 1, site, id: 'pm-a-diag', plan: 'baseline', applicant: 'repair-a',
  order: 'WO-A-001', reason: '抢修诊断：短时读取换热站 4210 诊断端口',
  scope: { source: 'relay', target: 'desk', protocol: 'tcp', ports: [4210, 4210] },
  devices: { source: ['192.0.2.10'], target: ['198.51.100.10'] },
  validFrom: M, validThrough: M + MIN,
};
const permitB = {
  version: 1, site, id: 'pm-b-diag', plan: 'baseline', applicant: 'repair-b',
  order: 'WO-B-002', reason: '第二条独立维修路径：读取 6210 UDP 诊断端口',
  scope: { source: 'relay', target: 'desk', protocol: 'udp', ports: [6210, 6210] },
  validFrom: M, validThrough: M + 10 * MIN,
};
const permitBad = {
  version: 1, site, id: 'pm-bad-isolation', plan: 'baseline', applicant: 'repair-x',
  order: 'WO-X-009', reason: '试图打开强制隔离边界 admin→relay',
  scope: { source: 'admin', target: 'relay', protocol: 'tcp', ports: [1460, 1470] },
  validFrom: M + 30 * MIN, validThrough: M + 40 * MIN,
};
const permitC = {
  version: 1, site, id: 'pm-c-pending', plan: 'baseline', applicant: 'repair-c',
  order: 'WO-C-003', reason: '交接时仍未兑现的新请求',
  scope: { source: 'relay', target: 'desk', protocol: 'tcp', ports: [4220, 4220] },
  validFrom: M + 30 * MIN, validThrough: M + 40 * MIN,
};
const permitD = {
  version: 1, site, id: 'pm-d-upcoming', plan: 'baseline', applicant: 'repair-d',
  order: 'WO-D-004', reason: '已批准但尚未到有效期开始',
  scope: { source: 'relay', target: 'desk', protocol: 'tcp', ports: [4230, 4230] },
  validFrom: M + 30 * MIN, validThrough: M + 45 * MIN,
};
const candidatePolicy = {
  site, version: 1, id: 'perm-diag-baseline',
  rules: [
    baselinePolicy.rules[0],
    { id: 'diag-a-port', action: 'allow',
      path: { source: 'relay', target: 'desk', protocol: 'tcp', ports: [4210, 4210] } },
    { id: 'diag-b-udp', action: 'allow',
      path: { source: 'relay', target: 'desk', protocol: 'udp', ports: [6210, 6210] } },
  ],
};

let fileSeq = 0;
function material(name, document) {
  const path = join(directory, `${name}-${++fileSeq}.json`);
  writeFileSync(path, JSON.stringify(document));
  return path;
}

function invoke(args, errorIncludes = null) {
  const child = spawnSync(process.execPath, ['cmd/main.js', ...args], {
    encoding: 'utf8', timeout: 15_000,
  });
  if (errorIncludes) {
    assert.equal(child.status, 1, `expected failure for ${args.join(' ')}\n${child.stdout}\n${child.stderr}`);
    assert.ok(child.stderr.includes(errorIncludes),
      `expected stderr to include ${errorIncludes}\n${child.stderr}`);
    return null;
  }
  assert.equal(child.status, 0, child.stderr);
  return JSON.parse(child.stdout);
}

function act(now, command, args = [], errorIncludes = null) {
  return invoke([command, '--database', database, '--now', String(now), ...args], errorIncludes);
}

function permitSub(now, subcommand, args = [], errorIncludes = null) {
  return invoke(['permit', subcommand, '--database', database, '--now', String(now), ...args], errorIncludes);
}

function observation(slot, flows) {
  return { site, version: 1, collector: 'collector', slot, status: 'complete', flows };
}

function deposit(now, slot, flows) {
  const docPath = material('observation', observation(slot, flows));
  const signed = invoke(['sign', '--input', docPath, '--private-key', keyFile]);
  const signedPath = material('signed-observation', signed);
  return act(now, 'submit', ['--input', signedPath]);
}

try {
  const registered = act(T_INIT, 'init', [
    '--network', material('network', network), '--baseline', material('baseline', baselinePolicy),
  ]);
  assert.ok(registered.networkDigest);

  // 发起：两条独立维修路径 + 隔离冲突申请 + 交接分类记录
  const reqA = act(T_REQ, 'permit-request', ['--input', material('permit-a', permitA)]);
  assert.equal(reqA.status, 'requested');
  assert.equal(reqA.boundaryCompliant, true);
  const reqB = permitSub(T_REQ, 'request', ['--input', material('permit-b', permitB)]);
  assert.equal(reqB.id, 'pm-b-diag');
  const reqBad = act(T_REQ, 'permit-request', ['--input', material('permit-bad', permitBad)]);
  assert.equal(reqBad.boundaryCompliant, false);
  assert.equal(reqBad.boundaryViolations[0].contract, 'no-admin-ingress');
  act(T_REQ, 'permit-request', ['--input', material('permit-c', permitC)]);
  act(T_REQ, 'permit-request', ['--input', material('permit-d', permitD)]);

  // 审批前独立预检（服务端重算），文档级预检同样拒绝隔离放宽
  const checkA = act(T_APP, 'permit-check', ['--id', 'pm-a-diag']);
  assert.equal(checkA.assessment.boundary.compliant, true);
  const docCheckBad = permitSub(T_APP, 'check', ['--input', material('permit-bad-doc', permitBad)]);
  assert.equal(docCheckBad.assessment.boundary.compliant, false);

  // 审批：必须有具名审批人与明确业务依据，且服务端再次校验
  invoke(['permit-approve', '--database', database, '--now', String(T_APP),
    '--id', 'pm-a-diag', '--operator', 'duty-officer-a'], 'basis is required');
  const apprA = act(T_APP, 'permit-approve', [
    '--id', 'pm-a-diag', '--operator', 'duty-officer-a',
    '--basis', '业务批准 WO-A-001：限时抢修诊断，范围与设备已核验',
    '--check', checkA.digest,
  ]);
  assert.equal(apprA.status, 'approved');
  assert.equal(apprA.duplicate, false);
  const apprB = permitSub(T_APP, 'approve', [
    '--id', 'pm-b-diag', '--operator', 'duty-officer-b',
    '--basis', '业务批准 WO-B-002：第二条独立诊断路径',
  ]);
  assert.equal(apprB.duplicate, false);
  act(T_APP, 'permit-approve', [
    '--id', 'pm-bad-isolation', '--operator', 'duty-officer-a', '--basis', '申请人声明安全',
  ], 'permit_boundary');
  act(T_APP, 'permit-withdraw', [
    '--id', 'pm-bad-isolation', '--operator', 'duty-officer-a',
    '--reason', '命中强制隔离边界，撤回申请',
  ]);
  act(T_APP, 'permit-approve', [
    '--id', 'pm-d-upcoming', '--operator', 'duty-officer-a', '--basis', '预先批准 WO-D-004 后续窗口',
  ]);
  const apprADup = act(T_APP, 'permit-approve', [
    '--id', 'pm-a-diag', '--operator', 'duty-officer-a',
    '--basis', '业务批准 WO-A-001：限时抢修诊断，范围与设备已核验',
  ]);
  assert.equal(apprADup.duplicate, true);

  // 有效期内的真实通信：常规必需上行 + 路径A 设备限定诊断 + 路径B UDP 诊断
  deposit(T_SUB1, M, [
    { source: '192.0.2.1', target: '198.51.100.2', protocol: 'tcp', port: 4101, result: 'passed', count: 5 },
    { source: '192.0.2.10', target: '198.51.100.10', protocol: 'tcp', port: 4210, result: 'passed', count: 7 },
    { source: '192.0.2.1', target: '198.51.100.2', protocol: 'udp', port: 6210, result: 'passed', count: 4 },
  ]);

  // 临近截止：路径A 的延时请求先作为尚未兑现的新请求
  const extReq = act(T_NEA, 'permit-extension', [
    '--id', 'pm-a-diag', '--through', String(M + 4 * MIN),
    '--applicant', 'repair-a', '--reason', '接近截止，需要有条件收尾', '--order', 'WO-A-001-EXT',
  ]);
  assert.equal(extReq.status, 'requested');
  act(T_NEA, 'permit-extension', [
    '--id', 'pm-a-diag', '--through', String(M + 25 * MIN),
    '--applicant', 'repair-a', '--reason', '重复延期',
  ], 'extension_pending');

  // 延时审批（走 wrap-approve 别名）：明确业务批准依据与最后截止时间
  const wrapBasis = '业务批准收尾延期 WO-A-001-EXT：最后截止 ' + (M + 4 * MIN) + '，仅限原范围';
  const wrap = act(T_EXT, 'permit-wrap-approve', [
    '--id', 'pm-a-diag', '--seq', '1', '--operator', 'duty-officer-a', '--basis', wrapBasis,
  ]);
  assert.equal(wrap.status, 'approved');
  assert.equal(wrap.finalThrough, M + 4 * MIN);
  assert.equal(act(T_EXT, 'permit-extension-approve', [
    '--id', 'pm-a-diag', '--seq', '1', '--operator', 'duty-officer-a', '--basis', wrapBasis,
  ]).duplicate, true);

  // 收尾分钟通信落在延期尾部
  deposit(T_SUB2, M + MIN, [
    { source: '192.0.2.1', target: '198.51.100.2', protocol: 'tcp', port: 4101, result: 'passed', count: 4 },
    { source: '192.0.2.10', target: '198.51.100.10', protocol: 'tcp', port: 4210, result: 'passed', count: 3 },
  ]);

  // 第一份当前移交材料：两条授权并存，A 有条件收尾，B 有效，C 是未兑现新请求
  const ho1 = act(T_HO1, 'handover', ['--expects', 'baseline', '--bootstrap']);
  const bp1 = ho1.handover.temporaryPermits;
  assert.equal(bp1.counts.authorized, 2);
  assert.equal(bp1.counts.pendingRequests, 1);
  assert.equal(bp1.pendingRequests[0].id, 'pm-c-pending');
  const aLive = bp1.authorized.find((item) => item.id === 'pm-a-diag');
  const bLive = bp1.authorized.find((item) => item.id === 'pm-b-diag');
  assert.equal(aLive.phase, 'wrap-up');
  assert.equal(aLive.effectiveDeadline, M + 4 * MIN);
  assert.equal(aLive.phases[1].basis.operator, 'duty-officer-a');
  assert.equal(bLive.phase, 'active');
  const traceA = act(T_HO1, 'trace', [
    '--source', '192.0.2.10', '--target', '198.51.100.10', '--protocol', 'tcp', '--port', '4210',
  ]);
  assert.equal(traceA.temporaryPermits[0].id, 'pm-a-diag');
  assert.equal(traceA.temporaryPermits[0].phase, 'wrap-up');
  assert.equal(traceA.active.action, 'deny');

  // 退出路径B（撤回），路径A 的收尾授权不被连带关闭
  act(T_WD_B, 'permit-withdraw', [
    '--id', 'pm-b-diag', '--operator', 'duty-officer-b', '--reason', '第二条路径诊断完成，提前撤回',
  ]);
  const listAfterB = act(T_WD_B, 'permit-list');
  const aAfterB = listAfterB.permits.find((item) => item.id === 'pm-a-diag');
  assert.equal(aAfterB.status, 'approved');
  assert.equal(aAfterB.phase, 'wrap-up');
  assert.equal(listAfterB.permits.find((item) => item.id === 'pm-b-diag').status, 'withdrawn');

  // 退出路径A（收尾完成关闭）
  act(T_CLOSE_A, 'permit-close', [
    '--id', 'pm-a-diag', '--operator', 'duty-officer-a', '--note', '收尾完成，端口恢复',
  ]);

  // 旧收尾证据仍可核对（permit-audit 别名），另一条独立授权记录完整
  const auditA = act(T_HO2, 'permit-audit', ['--id', 'pm-a-diag']);
  assert.equal(auditA.consistent, true);
  assert.ok(auditA.events.some((event) => event.kind === 'permit-wrap-approved'));
  assert.ok(auditA.events.some((event) => event.kind === 'permit-closed'));
  assert.equal(auditA.extensions[0].status, 'approved');
  assert.equal(auditA.extensions[0].basis, wrapBasis);
  const auditB = act(T_HO2, 'permit-show', ['--id', 'pm-b-diag']);
  assert.equal(auditB.consistent, true);
  assert.ok(auditB.events.some((event) => event.kind === 'permit-withdrawn'));

  // 最终移交材料：新请求 / 未开始 / 已退出证据三类分明，阶段规则有文字解释
  const ho2 = act(T_HO2, 'handover', ['--expects', 'baseline', '--bootstrap']);
  const bp2 = ho2.handover.temporaryPermits;
  assert.deepEqual(bp2.pendingRequests.map((item) => item.id), ['pm-c-pending']);
  assert.deepEqual(bp2.upcoming.map((item) => item.id), ['pm-d-upcoming']);
  assert.deepEqual(bp2.authorized, []);
  assert.deepEqual(bp2.settled.map((item) => item.id).sort(),
    ['pm-a-diag', 'pm-b-diag', 'pm-bad-isolation']);
  assert.ok(bp2.phaseNotes.some((note) => note.includes('pm-a-diag') && note.includes('仅在')));
  assert.ok(bp2.phaseNotes.some((note) => note.includes('pm-b-diag') && note.includes('撤回')));
  assert.equal(JSON.stringify(ho2).includes('publicKey'), false);

  // 后一次变更审查：候选永久策略包含诊断端口扩大，但审查必须识别临时许可出处
  act(T_STAGE, 'stage', ['--input', material('candidate', candidatePolicy)]);
  const review = act(T_REV, 'review', ['--from', String(M), '--through', String(M + 2 * MIN)]);
  const report = review.report;
  assert.deepEqual(report.blockers, []);
  assert.deepEqual(report.warnings, ['expanded-scope']);
  assert.equal(report.active.id, 'baseline');
  assert.deepEqual(report.observed.activeDrift, []);
  const byPort = Object.fromEntries(report.observed.permitTraffic.map((row) => [row.port, row]));
  assert.equal(byPort[4210].baseline.action, 'deny');
  assert.equal(byPort[4210].passed, 10);
  assert.deepEqual(byPort[4210].permits.map((detail) => [detail.permit, detail.phase, detail.passed]),
    [['pm-a-diag', 'validity', 7], ['pm-a-diag', 'wrap-up', 3]]);
  assert.equal(byPort[6210].passed, 4);
  assert.equal(byPort[6210].permits[0].permit, 'pm-b-diag');
  assert.ok(report.permitGrants.some((grant) => grant.id === 'pm-a-diag'));
  assert.ok(report.permitGrants.some((grant) => grant.id === 'pm-b-diag'));

  // 审查日志可重取，离线复核包带着许可上下文重算一致
  const reconstructed = act(T_REV, 'audit', ['--digest', review.digest]);
  assert.equal(reconstructed.consistent, true);
  assert.equal(reconstructed.permitTraffic.length, 2);
  const packet = act(T_REV, 'pack', ['--digest', review.digest]);
  const verified = invoke(['verify', '--input', material('offline-packet', packet),
    '--network-digest', registered.networkDigest, '--review-digest', review.digest]);
  assert.equal(verified.reviewDigest, review.digest);
  assert.equal(verified.inputCount, 2);
  assert.equal(verified.permitGrantCount, 5);
  assert.deepEqual(verified.findings.blockers, []);

  // 政策台账口径不变：新许可事件不混入 initialized/staged/reviewed/activated 计数
  const ledger = act(T_REV, 'ledger');
  assert.deepEqual(ledger.countedActivity, { initialized: 1, staged: 1, reviewed: 1, activated: 0 });
  const history = act(T_REV, 'history', ['--limit', '100']);
  const kinds = new Set(history.events.map((event) => event.kind));
  for (const kind of ['permit-requested', 'permit-approved', 'permit-extension-requested',
    'permit-wrap-approved', 'permit-withdrawn', 'permit-closed', 'reviewed', 'staged']) {
    assert.ok(kinds.has(kind), `history missing ${kind}`);
  }

  console.log(JSON.stringify({
    permitPaths: 2,
    boundaryViolationRejectedAtApproval: true,
    independentExit: {
      aClosedAfterWrapApproval: auditA.events.some((e) => e.kind === 'permit-closed'),
      bWithdrawnIndependently: auditB.events.some((e) => e.kind === 'permit-withdrawn'),
      aSurvivedBWithdrawal: aAfterB.status === 'approved',
      bSurvivedAClose: auditB.consistent,
    },
    wrapBasisFinalDeadline: wrap.finalThrough === M + 4 * MIN,
    handoverClassification: bp2.counts,
    laterReview: {
      digest: review.digest,
      blockers: report.blockers,
      temporaryTrafficPorts: report.observed.permitTraffic.map((row) => row.port),
      driftRecomputedFromPermits: report.observed.activeDrift.length === 0,
      offlineVerified: verified.reviewDigest === review.digest,
    },
    ledgerActivity: ledger.countedActivity,
  }, null, 2));
} finally {
  rmSync(directory, { recursive: true, force: true });
}

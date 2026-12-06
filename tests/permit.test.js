import assert from 'node:assert/strict';
import test from 'node:test';
import { verifyPacket } from '../release/packet.js';
import {
  CONTROL, flow, path, policy, PRIMARY, SITE, setup, SLOT,
} from './sample.js';

const M = SLOT;
const MIN = 60_000;
const T_INIT = M + 120_000;
const T_REQ = M + 120_000;
const T_APP = M + 121_000;
const T_SUB1 = M + 122_000;
const T_NEA = M + 9 * MIN + 30_000;
const T_EXT = M + 10 * MIN + 5_000;
const T_SUB2 = M + 11 * MIN;
const T_FILL = M + 11 * MIN;
const T_HO1 = M + 11 * MIN + 30_000;
const T_WD_B = M + 14 * MIN + 45_000;
const T_CLOSE_A = M + 16 * MIN;
const T_REQ_C = M + 16 * MIN + 10_000;
const T_APP_D = M + 16 * MIN + 20_000;
const T_HO2 = M + 17 * MIN;
const T_STAGE = M + 18 * MIN;
const T_REV = M + 18 * MIN + 30_000;

const A_SCOPE = path('relay', 'desk', [4210, 4210], 'tcp');
const B_SCOPE = path('relay', 'desk', [6210, 6210], 'udp');
const A_DEVICES = { source: ['192.0.2.10'], target: ['198.51.100.10'] };

function permitA() {
  return {
    version: 1, site: SITE, id: 'pm-a-diag', plan: 'before', applicant: 'repair-a',
    order: 'WO-A-001', reason: '抢修诊断：短时读取换热站 4210 诊断端口',
    scope: A_SCOPE, devices: A_DEVICES,
    validFrom: M, validThrough: M + 10 * MIN,
  };
}

function permitB() {
  return {
    version: 1, site: SITE, id: 'pm-b-diag', plan: 'before', applicant: 'repair-b',
    order: 'WO-B-002', reason: '诊断区读取 6210 UDP 端口（第二条独立维修路径）',
    scope: B_SCOPE,
    validFrom: M, validThrough: M + 15 * MIN,
  };
}

function permitBad() {
  return {
    version: 1, site: SITE, id: 'pm-bad-isolation', plan: 'before', applicant: 'repair-x',
    order: 'WO-X-009', reason: '试图打开 admin 到 relay 的强制隔离区间',
    scope: path('admin', 'relay', [4500, 4510], 'tcp'),
    validFrom: M + 30 * MIN, validThrough: M + 40 * MIN,
  };
}

function permitC() {
  return {
    version: 1, site: SITE, id: 'pm-c-pending', plan: 'before', applicant: 'repair-c',
    order: 'WO-C-003', reason: '交接时仍未获批的新诊断请求',
    scope: path('relay', 'desk', [4220, 4220], 'tcp'),
    validFrom: M + 30 * MIN, validThrough: M + 40 * MIN,
  };
}

function permitD() {
  return {
    version: 1, site: SITE, id: 'pm-d-upcoming', plan: 'before', applicant: 'repair-d',
    order: 'WO-D-004', reason: '已批准但尚未到有效期开始的许可',
    scope: path('relay', 'desk', [4230, 4230], 'tcp'),
    validFrom: M + 30 * MIN, validThrough: M + 45 * MIN,
  };
}

function submitSlot(y, slot, flows, clock) {
  y.setTime(clock);
  return y.service.submit(y.attest({ slot, status: 'complete', flows }));
}

test('permit request must bind the plan active at filing and approval re-checks isolation', (t) => {
  const y = setup(t);
  y.setTime(T_REQ);
  assert.equal(y.service.permitRequest(permitA()).status, 'requested');
  const check = y.service.permitCheck({ id: 'pm-a-diag' });
  assert.equal(check.assessment.boundary.compliant, true);
  assert.deepEqual(check.assessment.baseline.newlyOpened, [[4210, 4210]]);

  y.service.permitRequest(permitBad());
  const badCheck = y.service.permitCheck({ id: 'pm-bad-isolation' });
  assert.equal(badCheck.assessment.boundary.compliant, false);
  assert.equal(badCheck.assessment.boundary.violations[0].contract, 'never');
  assert.throws(() => y.service.permitApprove({
    id: 'pm-bad-isolation', operator: 'duty-officer', basis: '不应批准',
  }), { code: 'permit_boundary' });

  y.setTime(T_APP);
  const approved = y.service.permitApprove({
    id: 'pm-a-diag', operator: 'duty-officer',
    basis: '业务批准依据 WO-A-001：限时抢修诊断', check: check.digest,
  });
  assert.equal(approved.status, 'approved');
  assert.equal(approved.duplicate, false);
  assert.equal(y.service.permitApprove({
    id: 'pm-a-diag', operator: 'duty-officer',
    basis: '业务批准依据 WO-A-001：限时抢修诊断',
  }).duplicate, true);
  assert.throws(() => y.service.permitApprove({
    id: 'pm-a-diag', operator: 'other-officer', basis: '不同依据',
  }), { code: 'approval_conflict' });
  assert.throws(() => y.service.permitApprove({
    id: 'pm-a-diag', operator: 'duty-officer', basis: '业务批准依据 WO-A-001：限时抢修诊断',
    check: 'a'.repeat(64),
  }), { code: 'check_stale' });
  assert.throws(() => y.service.permitExtension({
    id: 'pm-a-diag', through: M + 5 * MIN, applicant: 'repair-a', reason: '早于原截止',
  }), { code: 'extension_window' });
  assert.throws(() => y.service.permitExtension({
    id: 'pm-bad-isolation', through: M + 30 * MIN, applicant: 'repair-x', reason: '未获批许可延期',
  }), { code: 'permit_state' });
});

test('a permit filed against the old plan cannot be approved after the reference plan changes', (t) => {
  const y = setup(t);
  y.setTime(T_REQ);
  y.service.permitRequest({ ...permitC(), id: 'pm-pending-plan' });
  y.record();
  y.service.stage(policy('next'));
  const review = y.service.review({ from: SLOT, through: SLOT + MIN });
  y.service.approve({
    digest: review.digest, expectedActive: 'before', operator: 'shift-alpha', allowExpansion: false,
  });
  assert.equal(y.service.status().active.id, 'next');
  assert.throws(() => y.service.permitApprove({
    id: 'pm-pending-plan', operator: 'duty-officer', basis: '试图按旧计划批准',
  }), { code: 'plan_changed' });
  assert.throws(() => y.service.permitRequest(permitA()), { code: 'plan_mismatch' });
});

test('two independent permit paths run request, approval, near-deadline wrap-up, exit and stay independent', (t) => {
  const y = setup(t);

  // --- 发起：两条独立路径 + 一个隔离冲突申请 + 两个交接分类用记录 ---
  y.setTime(T_REQ);
  y.service.permitRequest(permitA());
  y.service.permitRequest(permitB());
  y.service.permitRequest(permitBad());
  y.service.permitRequest(permitC());
  y.service.permitRequest(permitD());

  // 文档级预检（不落库）同样不能放宽隔离边界
  const documentCheck = y.service.permitCheck({ input: permitBad() });
  assert.equal(documentCheck.assessment.boundary.compliant, false);

  // --- 审批：独立审批事实，服务端独立重算边界与计划 ---
  y.setTime(T_APP);
  const checkA = y.service.permitCheck({ id: 'pm-a-diag' });
  const apprA = y.service.permitApprove({
    id: 'pm-a-diag', operator: 'duty-officer-a',
    basis: '批准路径A：WO-A-001 抢修诊断，范围 4210/tcp 且限定两台设备', check: checkA.digest,
  });
  assert.equal(apprA.assessment.boundary.compliant, true);
  const apprB = y.service.permitApprove({
    id: 'pm-b-diag', operator: 'duty-officer-b',
    basis: '批准路径B：WO-B-002 独立 UDP 诊断',
  });
  assert.equal(apprB.duplicate, false);
  assert.throws(() => y.service.permitApprove({
    id: 'pm-bad-isolation', operator: 'duty-officer-a', basis: '申请人声明安全',
  }), { code: 'permit_boundary' });
  // 冲突申请由值班员撤回（撤销尚未兑现的申请）
  y.service.permitWithdraw({
    id: 'pm-bad-isolation', operator: 'duty-officer-a', reason: '命中强制隔离边界，撤回申请',
  });
  y.service.permitApprove({
    id: 'pm-d-upcoming', operator: 'duty-officer-a', basis: '预先批准的后续窗口 WO-D-004',
  });

  // --- 采集：有效期内两条路径的真实通信 + 必需合约通信 ---
  submitSlot(y, M, [
    flow({ count: 5 }),
    flow({ source: A_DEVICES.source[0], target: A_DEVICES.target[0], port: 4210, count: 7 }),
    flow({ protocol: 'udp', port: 6210, count: 4 }),
  ], T_SUB1);

  // --- 临近截止：路径A 的延时新请求先作为“尚未兑现的新请求”出现 ---
  y.setTime(T_NEA);
  const extensionRequest = y.service.permitExtension({
    id: 'pm-a-diag', through: M + 20 * MIN, applicant: 'repair-a',
    reason: '诊断读取接近截止，需要有条件收尾', order: 'WO-A-001-EXT',
  });
  assert.equal(extensionRequest.status, 'requested');
  assert.throws(() => y.service.permitExtension({
    id: 'pm-a-diag', through: M + 25 * MIN, applicant: 'repair-a', reason: '重复提交延期',
  }), { code: 'extension_pending' });
  const briefingNear = y.service.permitBriefing();
  assert.equal(briefingNear.pendingRequests.some((item) =>
    item.kind === 'extension-request' && item.permit === 'pm-a-diag'), true);

  // --- 延时审批：明确的业务批准依据 + 最后截止时间，进入有条件收尾阶段 ---
  y.setTime(T_EXT);
  const wrapBasis = '业务批准收尾延期：WO-A-001-EXT，最后截止 M+20min，仅限原范围';
  const wrap = y.service.permitExtensionApprove({
    id: 'pm-a-diag', seq: 1, operator: 'duty-officer-a', basis: wrapBasis,
  });
  assert.equal(wrap.status, 'approved');
  assert.equal(wrap.finalThrough, M + 20 * MIN);
  assert.equal(y.service.permitExtensionApprove({
    id: 'pm-a-diag', seq: 1, operator: 'duty-officer-a', basis: wrapBasis,
  }).duplicate, true);

  // 收尾分钟的观察（落在延期尾部，相位应为 wrap-up）
  submitSlot(y, M + 10 * MIN, [
    flow({ count: 4 }),
    flow({ source: A_DEVICES.source[0], target: A_DEVICES.target[0], port: 4210, count: 3 }),
  ], T_SUB2);
  // 补齐窗口内其余完整空分钟，保证逐分钟覆盖
  for (let k = 1; k <= 9; k += 1) {
    submitSlot(y, M + k * MIN, [], T_FILL);
  }

  // --- 第一次移交材料：两条授权都在，A 为有条件收尾，B 仍在有效期 ---
  y.setTime(T_HO1);
  const ho1 = y.service.handover('before', true);
  const bp1 = ho1.handover.temporaryPermits;
  assert.equal(bp1.counts.authorized, 2);
  const aLive = bp1.authorized.find((item) => item.id === 'pm-a-diag');
  const bLive = bp1.authorized.find((item) => item.id === 'pm-b-diag');
  assert.equal(aLive.phase, 'wrap-up');
  assert.equal(aLive.effectiveDeadline, M + 20 * MIN);
  assert.equal(aLive.phases[1].name, 'wrap-up');
  assert.equal(aLive.phases[1].basis.operator, 'duty-officer-a');
  assert.match(aLive.phases[1].basis.basis, /WO-A-001-EXT/);
  assert.equal(bLive.phase, 'active');
  assert.equal(bp1.pendingRequests.length, 1); // 仅 pm-c-pending 这条新请求
  assert.equal(bp1.pendingRequests[0].id, 'pm-c-pending');

  // trace 在当前时刻能指出通信来自有效临时许可（含相位）
  const traceA = y.service.explain({
    source: A_DEVICES.source[0], target: A_DEVICES.target[0], protocol: 'tcp', port: 4210,
  });
  assert.equal(traceA.temporaryPermits.length, 1);
  assert.equal(traceA.temporaryPermits[0].id, 'pm-a-diag');
  assert.equal(traceA.temporaryPermits[0].phase, 'wrap-up');
  assert.equal(traceA.active.action, 'deny');
  const traceB = y.service.explain({
    source: PRIMARY, target: CONTROL, protocol: 'udp', port: 6210,
  });
  assert.equal(traceB.temporaryPermits[0].id, 'pm-b-diag');
  assert.equal(traceB.temporaryPermits[0].phase, 'validity');

  // --- 退出：路径B 提前撤回；路径A 的收尾授权不受影响 ---
  y.setTime(T_WD_B);
  const withdrawnB = y.service.permitWithdraw({
    id: 'pm-b-diag', operator: 'duty-officer-b', reason: '第二条路径诊断完成，提前撤回',
  });
  assert.equal(withdrawnB.status, 'withdrawn');
  const listAfterB = y.service.permitList();
  const aStill = listAfterB.permits.find((item) => item.id === 'pm-a-diag');
  assert.equal(aStill.status, 'approved');
  assert.equal(aStill.phase, 'wrap-up');
  assert.equal(listAfterB.permits.find((item) => item.id === 'pm-b-diag').status, 'withdrawn');

  // 路径A 登记退出（收尾完成关闭）；B 的独立记录不被连带改动
  y.setTime(T_CLOSE_A);
  const closedA = y.service.permitClose({
    id: 'pm-a-diag', operator: 'duty-officer-a', note: '收尾完成，诊断端口恢复，退出检修许可',
  });
  assert.equal(closedA.status, 'closed');
  const showB = y.service.permitShow('pm-b-diag');
  assert.equal(showB.consistent, true);
  assert.ok(showB.events.some((event) => event.kind === 'permit-withdrawn'));
  assert.equal(showB.permit.exit.kind, 'withdrawn');
  const showA = y.service.permitShow('pm-a-diag');
  assert.ok(showA.events.map((event) => event.kind).includes('permit-wrap-approved'));
  assert.ok(showA.events.map((event) => event.kind).includes('permit-closed'));
  assert.equal(showA.extensions[0].status, 'approved');
  assert.equal(showA.extensions[0].finalThrough, M + 20 * MIN);

  // --- 最终移交材料：区分未兑现新请求 / 已获准未开始 / 已退出但证据可核对 ---
  y.setTime(T_HO2);
  const ho2 = y.service.handover('before', true);
  const bp2 = ho2.handover.temporaryPermits;
  assert.deepEqual(bp2.pendingRequests.map((item) => item.id), ['pm-c-pending']);
  assert.deepEqual(bp2.upcoming.map((item) => item.id), ['pm-d-upcoming']);
  assert.deepEqual(bp2.authorized, []);
  assert.deepEqual(bp2.settled.map((item) => item.id).sort(),
    ['pm-a-diag', 'pm-b-diag', 'pm-bad-isolation']);
  const settledA = bp2.settled.find((item) => item.id === 'pm-a-diag');
  assert.equal(settledA.phases[1].basis.basis, wrapBasis);
  assert.equal(showA.extensions[0].basis, wrapBasis);
  assert.ok(bp2.phaseNotes.some((note) => note.includes('pm-a-diag') && note.includes('仅在')));
  assert.ok(bp2.phaseNotes.some((note) => note.includes('pm-b-diag') && note.includes('撤回')));
  // 移交单不含采集原件或密钥
  assert.equal(JSON.stringify(ho2).includes('publicKey'), false);
  assert.equal(JSON.stringify(ho2).includes('"flows"'), false);

  // 重启后旧收尾证据仍可核对
  y.reopen();
  y.setTime(T_HO2);
  assert.equal(y.service.permitShow('pm-a-diag').consistent, true);
  assert.equal(y.service.permitShow('pm-b-diag').consistent, true);

  // --- 后一次变更审查：必须认出通信来自有效临时许可，且不得重算成永久放行 ---
  y.setTime(T_STAGE);
  y.service.stage(policy('perm-diag-baseline', [
    ...policy('before').rules,
    { id: 'diag-a-port', action: 'allow', path: A_SCOPE },
    { id: 'diag-b-udp', action: 'allow', path: B_SCOPE },
  ]));
  const fullWindow = { from: M, through: M + 11 * MIN };
  y.setTime(T_REV);
  const reviewed = y.service.review(fullWindow);
  const report = reviewed.report;
  assert.deepEqual(report.blockers, []);
  assert.deepEqual(report.warnings, ['expanded-scope']);
  assert.equal(report.active.id, 'before'); // 审查绝不改动当前永久基准
  assert.equal(y.service.status().active.id, 'before');

  // 临时许可解释了全部基线拒绝的诊断流量，因此不构成 active-policy-drift
  assert.deepEqual(report.observed.activeDrift, []);
  const trafficByPort = Object.fromEntries(report.observed.permitTraffic.map((row) => [row.port, row]));
  assert.equal(trafficByPort[4210].baseline.action, 'deny');
  assert.equal(trafficByPort[4210].baseline.rule, null);
  assert.equal(trafficByPort[4210].passed, 10);
  assert.deepEqual(trafficByPort[4210].permits.map((detail) => [detail.permit, detail.phase, detail.passed]),
    [['pm-a-diag', 'validity', 7], ['pm-a-diag', 'wrap-up', 3]]);
  assert.equal(trafficByPort[6210].baseline.action, 'deny');
  assert.equal(trafficByPort[6210].passed, 4);
  assert.equal(trafficByPort[6210].permits[0].permit, 'pm-b-diag');
  // 必需合约仍由常规上行观察满足，临时流量没有被拿去充当永久必要通信
  assert.equal(report.presence[0].contract, 'needed');
  assert.ok(report.presence[0].seen >= 9);
  assert.equal(report.permitGrants.some((grant) => grant.id === 'pm-a-diag'), true);
  assert.equal(report.permitGrants.some((grant) => grant.id === 'pm-b-diag'), true);

  // 审查可从签名原件与固定许可上下文重建，离线包同样能核验出处
  const historical = y.service.reconstruct(reviewed.digest);
  assert.equal(historical.consistent, true);
  assert.equal(historical.permitTraffic.length, 2);
  const packet = y.service.pack(reviewed.digest);
  const offline = verifyPacket(packet, {
    networkDigest: y.registered.networkDigest, reviewDigest: reviewed.digest,
  });
  assert.equal(offline.reviewDigest, reviewed.digest);
  assert.equal(offline.inputCount, 11);
  assert.equal(offline.permitGrantCount, 5); // A B bad C D 全部固定在审查上下文中
  assert.deepEqual(offline.findings.blockers, []);

  // 永久扩大只能作为独立的、带明确确认的变更审批发生；许可记录继续独立可查
  const activation = y.service.approve({
    digest: reviewed.digest, expectedActive: 'before', operator: 'change-officer',
    allowExpansion: true,
  });
  assert.equal(activation.policy, 'perm-diag-baseline');
  const finalHandover = y.service.handover('perm-diag-baseline');
  assert.equal(finalHandover.handover.decision.basis, 'review');
  assert.equal(finalHandover.handover.temporaryPermits.counts.total, 5);
  assert.equal(y.service.permitShow('pm-a-diag').consistent, true);
  assert.equal(y.service.permitShow('pm-b-diag').consistent, true);
});

test('permit lifecycle rejects malformed scope, windows and unsupported identifiers', (t) => {
  const y = setup(t);
  y.setTime(T_REQ);
  assert.throws(() => y.service.permitRequest({ ...permitA(), id: 'Bad_Id' }), { code: 'identifier' });
  assert.throws(() => y.service.permitRequest({ ...permitA(), scope: path('relay', 'relay', [1, 2]) }),
    { code: 'path_zones' });
  assert.throws(() => y.service.permitRequest({ ...permitA(), validThrough: M + MIN + 1 }),
    { code: 'slot_alignment' });
  assert.throws(() => y.service.permitRequest({ ...permitA(), validFrom: M + 10 * MIN, validThrough: M }),
    { code: 'permit_window' });
  assert.throws(() => y.service.permitRequest({
    ...permitA(), devices: { source: ['203.0.113.9'], target: ['198.51.100.10'] },
  }), { code: 'device_scope' });
  assert.throws(() => y.service.permitApprove({ id: 'missing', operator: 'o', basis: 'b' }),
    { code: 'permit_missing' });
});

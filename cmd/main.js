import { createPrivateKey } from 'node:crypto';
import { closeSync, fstatSync, openSync, readSync } from 'node:fs';
import { parseArgs } from 'node:util';
import { decimal, ensure, MAX_PORT, MAX_TIME } from '../config/values.js';
import { signObservation } from '../observe/wire.js';
import { verifyPacket } from '../release/packet.js';
import { boundaryService } from '../release/service.js';

const string = { type: 'string' };
const limits = { document: 1024 * 1024, evidence: 64 * 1024 * 1024, key: 8192 };

function bytes(path, max) {
  const file = openSync(path, 'r');
  try {
    const stat = fstatSync(file);
    const { size } = stat;
    ensure(stat.isFile() && size <= max, 'input_size', 'Input must be a regular file within its limit');
    const value = Buffer.alloc(size + 1);
    let offset = 0;
    while (offset <= size) {
      const count = readSync(file, value, offset, value.length - offset);
      if (count === 0) {
        break;
      }
      offset += count;
    }
    ensure(offset === size, 'input_changed', 'Input size changed during read');
    return value.subarray(0, size);
  } finally {
    closeSync(file);
  }
}

function json(path, cap = limits.document) {
  return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes(path, cap)));
}

function flags(args, schema, required) {
  const { values } = parseArgs({ args, options: schema });
  for (const name of required) {
    ensure(values[name], 'argument_missing', `Provide --${name}`);
  }
  return values;
}

function window(values) {
  return {
    from: decimal(values.from, 1, MAX_TIME, 'from'),
    through: decimal(values.through, 1, MAX_TIME, 'through'),
  };
}

function write(result) {
  process.stdout.write(JSON.stringify(result, null, 2) + '\n');
}

const task = (required, run, optional = {}) => ({
  schema: { ...Object.fromEntries(required.map((key) => [key, string])), ...optional }, required, run,
});

const pick = (options, ...names) => {
  for (const name of names) {
    if (options[name] !== undefined && options[name] !== null && options[name] !== '') {
      return options[name];
    }
  }
  return null;
};
const idOptions = { id: string, permit: string, 'permit-id': string };
const actorOptions = { operator: string, approver: string };
const basisOptions = { basis: string, 'business-basis': string, reason: string, decision: string };
const documentOptions = { input: string, document: string, file: string };

const permitRequestTask = task([], (service, options) => {
  const documentPath = pick(options, 'input', 'document', 'file');
  ensure(documentPath, 'argument_missing', 'Provide --input <permit request document>');
  return service.permitRequest(json(documentPath));
}, documentOptions);
const permitCheckTask = task([], (service, options) => {
  const documentPath = pick(options, 'input', 'document', 'file');
  return service.permitCheck({
    id: pick(options, 'id', 'permit', 'permit-id'),
    input: documentPath ? json(documentPath) : null,
  });
}, { ...idOptions, ...documentOptions });
const permitApproveTask = task([], (service, options) => service.permitApprove({
  id: pick(options, 'id', 'permit', 'permit-id'),
  operator: pick(options, 'operator', 'approver'),
  basis: pick(options, 'basis', 'business-basis', 'reason'),
  check: pick(options, 'check', 'check-digest'),
  expects: pick(options, 'expects', 'expected'),
}), {
  ...idOptions, ...actorOptions, ...basisOptions,
  check: string, 'check-digest': string, expects: string, expected: string,
});
const permitExtensionTask = task([], (service, options) => service.permitExtension({
  id: pick(options, 'id', 'permit', 'permit-id'),
  through: decimal(pick(options, 'through', 'deadline', 'final-through', 'until'), 1, MAX_TIME, 'through'),
  applicant: pick(options, 'applicant'),
  reason: pick(options, 'reason'),
  order: pick(options, 'order', 'order-ref', 'work-order'),
}), {
  ...idOptions, through: string, deadline: string, 'final-through': string, until: string,
  applicant: string, reason: string, order: string, 'order-ref': string, 'work-order': string,
});
const permitExtensionApproveTask = task([], (service, options) =>
  service.permitExtensionApprove({
    id: pick(options, 'id', 'permit', 'permit-id'),
    seq: decimal(pick(options, 'seq', 'extension', 'extension-seq'), 1, 1_000_000, 'seq'),
    operator: pick(options, 'operator', 'approver'),
    basis: pick(options, 'basis', 'business-basis', 'decision', 'reason'),
  }), { ...idOptions, ...actorOptions, ...basisOptions, seq: string, extension: string, 'extension-seq': string });
const permitWithdrawTask = task([], (service, options) => service.permitWithdraw({
  id: pick(options, 'id', 'permit', 'permit-id'),
  operator: pick(options, 'operator', 'approver'),
  reason: pick(options, 'reason', 'note'),
}), { ...idOptions, ...actorOptions, reason: string, note: string });
const permitCloseTask = task([], (service, options) => service.permitClose({
  id: pick(options, 'id', 'permit', 'permit-id'),
  operator: pick(options, 'operator', 'approver'),
  note: pick(options, 'note', 'reason'),
}), { ...idOptions, ...actorOptions, note: string, reason: string });
const permitListTask = task([], (service, options) => service.permitList({
  status: pick(options, 'status', 'state'), phase: pick(options, 'phase'),
}), { status: string, state: string, phase: string });
const permitShowTask = task([], (service, options) =>
  service.permitShow(pick(options, 'id', 'permit', 'permit-id')), idOptions);
const permitBriefingTask = task([], (service) => service.permitBriefing());

const operations = {
  init: task(['network', 'baseline'], (service, options) => service.install(json(options.network), json(options.baseline))),
  stage: task(['input'], (service, options) => service.stage(json(options.input))),
  submit: task(['input'], (service, options) => service.submit(json(options.input))),
  inventory: task(['from', 'through'], (service, options) => service.inventory(window(options), options.collector),
    { collector: string }),
  observation: task(['collector', 'slot'], (service, options) => service.observation(options.collector,
    decimal(options.slot, 1, MAX_TIME, 'slot'))),
  precheck: task([], (service, options) => service.precheck(options.rule), { rule: string }),
  review: task(['from', 'through'], (service, options) => service.review(window(options))),
  approval: task(['digest', 'expects', 'operator'], (service, options) => service.approve({
    digest: options.digest, expectedActive: options.expects, operator: options.operator,
    allowExpansion: options['allow-expansion'],
  }), { 'allow-expansion': { type: 'boolean', default: false } }),
  report: task(['digest'], (service, options) => service.getReview(options.digest)),
  slice: task(['digest','source','target','protocol'], (service, options) => service.slice(options.digest, {
    source: options.source, target: options.target, protocol: options.protocol,
    port: options.port ? decimal(options.port, 1, MAX_PORT, 'port') : null,
  }), { port: string }),
  handover: task(['expects'], (service, options) => service.handover(options.expects, options.bootstrap),
    { bootstrap: { type: 'boolean', default: false } }),
  pack: task(['digest'], (service, options) => service.pack(options.digest)),
  ledger: task([], (service) => service.ledger()),
  audit: task(['digest'], (service, options) => service.reconstruct(options.digest)),
  trace: task(['source', 'target', 'protocol', 'port'], (service, options) => service.explain({
    source: options.source, target: options.target, protocol: options.protocol,
    port: decimal(options.port, 1, MAX_PORT, 'port'),
  })),
  status: task([], (service) => service.status()),
  history: task([], (service, options) => service.history(
    decimal(options.after ?? '0', 0, Number.MAX_SAFE_INTEGER, 'after'),
    decimal(options.limit ?? '25', 1, 100, 'limit')), { after: string, limit: string }),

  // Temporary maintenance permits (临时检修许可): exact scope and duration.
  'permit-request': permitRequestTask,
  'permit-create': permitRequestTask,
  'permit-apply': permitRequestTask,
  'permit-check': permitCheckTask,
  'permit-approve': permitApproveTask,
  'permit-authorize': permitApproveTask,
  'permit-approval': permitApproveTask,
  'permit-extension': permitExtensionTask,
  'permit-extend': permitExtensionTask,
  'permit-delay': permitExtensionTask,
  'permit-extension-approve': permitExtensionApproveTask,
  'permit-extend-approve': permitExtensionApproveTask,
  'permit-extension-approval': permitExtensionApproveTask,
  'permit-wrap-approve': permitExtensionApproveTask,
  'permit-wrap': permitExtensionApproveTask,
  'permit-wrapup': permitExtensionApproveTask,
  'permit-withdraw': permitWithdrawTask,
  'permit-revoke': permitWithdrawTask,
  'permit-cancel': permitWithdrawTask,
  'permit-close': permitCloseTask,
  'permit-exit': permitCloseTask,
  'permit-complete': permitCloseTask,
  'permit-list': permitListTask,
  permits: permitListTask,
  'permit-status': permitListTask,
  'permit-show': permitShowTask,
  'permit-get': permitShowTask,
  'permit-audit': permitShowTask,
  'permit-briefing': permitBriefingTask,
  'permit-handover': permitBriefingTask,
  'permit-report': permitBriefingTask,
};

const PERMIT_SUBCOMMANDS = {
  request: 'permit-request', create: 'permit-request', apply: 'permit-request', file: 'permit-request',
  check: 'permit-check', assess: 'permit-check',
  approve: 'permit-approve', authorize: 'permit-approve', approval: 'permit-approve',
  extension: 'permit-extension', extend: 'permit-extension', delay: 'permit-extension',
  'extension-approve': 'permit-extension-approve',
  'extend-approve': 'permit-extend-approve',
  'extension-approval': 'permit-extension-approval',
  'wrap-approve': 'permit-wrap-approve', wrap: 'permit-wrap', wrapup: 'permit-wrapup',
  withdraw: 'permit-withdraw', revoke: 'permit-revoke', cancel: 'permit-cancel',
  close: 'permit-close', exit: 'permit-exit', complete: 'permit-complete',
  list: 'permit-list', ls: 'permit-list', status: 'permit-status',
  show: 'permit-show', get: 'permit-get', audit: 'permit-audit',
  briefing: 'permit-briefing', handover: 'permit-handover', report: 'permit-report',
};

function local(command, args) {
  const action = operations[command];
  const settings = flags(args, { database: string, now: string, ...action.schema }, ['database', ...action.required]);
  const clock = settings.now ? () => decimal(settings.now, 1, MAX_TIME, 'now') : Date.now;
  const service = boundaryService({ database: settings.database, clock });
  try {
    write(action.run(service, settings));
  } finally {
    service.close();
  }
}

function verify(args) {
  const spec = task(['input', 'network-digest', 'review-digest']);
  const values = flags(args, spec.schema, spec.required);
  write(verifyPacket(json(values.input, limits.evidence), {
    networkDigest: values['network-digest'], reviewDigest: values['review-digest'],
  }));
}

function sign(args) {
  const values = flags(args, { input: string, 'private-key': string }, ['input', 'private-key']);
  const privateKey = createPrivateKey(bytes(values['private-key'], limits.key));
  write(signObservation(json(values.input), privateKey));
}

try {
  const [command, ...args] = process.argv.slice(2);
  if (command === 'sign') {
    sign(args);
  } else if (command === 'verify') {
    verify(args);
  } else if (!command || command === '--help' || command === '-h') {
    process.stdout.write('供热通信边界审查台\n'
      + 'sign | verify | ' + Object.keys(operations).join(' | ') + '\n'
      + '临时许可也可用子命令：permit <request|check|approve|extension|extension-approve|withdraw|close|list|show|briefing> ...\n'
      + '所有库命令支持可选 --now <UTC毫秒> 用于确定性演练。\n');
  } else if (command === 'permit') {
    const [subcommand, ...rest] = args;
    const target = PERMIT_SUBCOMMANDS[subcommand];
    ensure(target, 'unknown_command', 'Unknown permit subcommand; use request|check|approve|extension|extension-approve|withdraw|close|list|show|briefing');
    local(target, rest);
  } else {
    ensure(Object.hasOwn(operations, command), 'unknown_command', 'Unknown command');
    local(command, args);
  }
} catch (error) {
  process.stderr.write(`${error.code ? error.code + ': ' : ''}${error.message}\n`);
  process.exitCode = 1;
}

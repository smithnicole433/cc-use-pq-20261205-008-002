import { PROTOCOLS } from '../config/network.js';
import { boundedWindow, integer, MAX_PORT, MAX_TIME, object, oneOf, token } from '../config/values.js';
import { inventoryPage, submit } from '../observe/inventory.js';
import { eventPage, installation, store } from '../persistence/database.js';
import { explainSlot } from '../observe/provenance.js';
import { slice } from './slices.js';
import { handover } from './handover.js';
import { packReview } from './packet.js';
import { inspectLedger } from './ledger.js';
import { preliminary } from './precheck.js';
import { trace } from '../policy/trace.js';
import { reconstruct } from './audit.js';
import { activeNetwork, approve, install, readPolicy, saveReview, savedReview, stagePolicy } from './workflow.js';
import {
  permitBriefing, permitCheck, permitClose, permitExtensionApprove, permitExtensionRequest,
  permitList, permitOverlayForFlow, permitApprove, permitRequest, permitShow, permitWithdraw,
} from './permit-workflow.js';

export function boundaryService({ database, clock = Date.now }) {
  const q = store(database);
  function now() {
    return integer(clock(), 1, MAX_TIME, 'clock');
  }

  return {
    close: q.close,
    install: (network, baseline) => q.write(() => install(q, network, baseline, now())),
    stage: (rules) => q.write(() => stagePolicy(q, rules, now())),
    submit: (evidence) => q.write(() => submit(q, activeNetwork(installation(q)), evidence, now())),
    review: (window) => q.write(() => saveReview(q, window, now())),
    approve: (input) => q.write(() => approve(q, input, now())),
    getReview: (hash) => q.read(() => savedReview(q, hash)),
    history: (after, limit) => eventPage(q, integer(after, 0, Number.MAX_SAFE_INTEGER, 'after'),
      integer(limit, 1, 100, 'limit')),
    slice: (hash, filter) => slice(q, hash, filter),
    handover: (expected, bootstrap = false) => handover(q, expected, bootstrap, now()),
    pack: (hash) => packReview(q, hash),
    ledger: () => inspectLedger(q),
    reconstruct: (hash) => q.read(() => reconstruct(q, hash)),
    inventory(window, collector = null) {
      const span = boundedWindow(window);
      const filter = collector === null ? null : token(collector, 'collector');
      return q.read(() => inventoryPage(q, activeNetwork(installation(q)), span, filter));
    },
    precheck(rule = null) {
      return preliminary(q, rule === null ? null : token(rule, 'rule'));
    },
    observation(collector, slot) {
      return q.read(() => explainSlot(q, activeNetwork(installation(q)), collector, slot));
    },
    status() {
      return q.read(() => {
        const state = installation(q);
        const network = activeNetwork(state);
        const active = readPolicy(q, network, state.active);
        const candidate = state.candidate && readPolicy(q, network, state.candidate);
        const permitCounts = q.all("SELECT status, COUNT(*) AS n FROM permits GROUP BY status")
          .reduce((acc, row) => ({ ...acc, [row.status]: row.n }), {});
        return {
          site: network.document.site, networkDigest: network.digest,
          active: { id: state.active, digest: active.digest },
          candidate: candidate ? { id: state.candidate, digest: candidate.digest } : null,
          permits: { requested: permitCounts.requested ?? 0, approved: permitCounts.approved ?? 0,
            withdrawn: permitCounts.withdrawn ?? 0, closed: permitCounts.closed ?? 0, total:
              Object.values(permitCounts).reduce((a, b) => a + b, 0) },
          changedAt: state.changed_at,
        };
      });
    },
    explain(input) {
      object(input, ['source', 'target', 'protocol', 'port'], 'flow');
      const protocol = oneOf(input.protocol, PROTOCOLS, 'protocol');
      const port = integer(input.port, 1, MAX_PORT, 'port');
      return q.read(() => {
        const state = installation(q);
        const network = activeNetwork(state);
        const active = readPolicy(q, network, state.active);
        const candidate = state.candidate ? readPolicy(q, network, state.candidate) : null;
        const overlay = permitOverlayForFlow(q, { ...input, protocol, port }, now());
        return trace(network, active, candidate, { ...input, protocol, port }, overlay);
      });
    },

    // Temporary maintenance permits: exact scope + bounded lifetime, bound to the
    // plan active when the request is filed, never merged into the baseline.
    permitRequest: (document) => q.write(() => permitRequest(q, document, now())),
    requestPermit: (document) => q.write(() => permitRequest(q, document, now())),
    createPermit: (document) => q.write(() => permitRequest(q, document, now())),
    permitCheck: (selection = {}) => q.read(() => permitCheck(q, selection, now())),
    checkPermit: (selection = {}) => q.read(() => permitCheck(q, selection, now())),
    permitApprove: (input) => q.write(() => permitApprove(q, input, now())),
    approvePermit: (input) => q.write(() => permitApprove(q, input, now())),
    permitExtension: (input) => q.write(() => permitExtensionRequest(q, input, now())),
    requestPermitExtension: (input) => q.write(() => permitExtensionRequest(q, input, now())),
    permitExtensionApprove: (input) => q.write(() => permitExtensionApprove(q, input, now())),
    approvePermitExtension: (input) => q.write(() => permitExtensionApprove(q, input, now())),
    permitWithdraw: (input) => q.write(() => permitWithdraw(q, input, now())),
    withdrawPermit: (input) => q.write(() => permitWithdraw(q, input, now())),
    permitClose: (input) => q.write(() => permitClose(q, input, now())),
    closePermit: (input) => q.write(() => permitClose(q, input, now())),
    permitList: (filter = {}) => q.read(() => permitList(q, filter, now())),
    listPermits: (filter = {}) => q.read(() => permitList(q, filter, now())),
    permitShow: (id) => q.read(() => permitShow(q, id, now())),
    showPermit: (id) => q.read(() => permitShow(q, id, now())),
    getPermit: (id) => q.read(() => permitShow(q, id, now())),
    permitAudit: (id) => q.read(() => permitShow(q, id, now())),
    permitBriefing: () => q.read(() => permitBriefing(q, now())),
    permitHandover: () => q.read(() => permitBriefing(q, now())),
  };
}

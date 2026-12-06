// Facade for the temporary maintenance permit subsystem.
// Pure domain rules live in ../permit/model.js; transactional lifecycle
// operations live in ./permit-workflow.js and are also exposed on
// boundaryService() by release/service.js.
export {
  PERMIT_VERSION,
  loadPermitDocument,
  assessPermit,
  permitOverlay,
  extensionDeadline,
  approvedExtensions,
  phaseWindows,
  permitPhase,
  slotPhase,
  normalizeGrant,
  coveringGrants,
  grantMatchesFlow,
  currentGrants,
  sortGrants,
  permitId,
  actor,
  businessReference,
} from '../permit/model.js';
export {
  permitRequest,
  permitCheck,
  permitApprove,
  permitExtensionRequest,
  permitExtensionApprove,
  permitWithdraw,
  permitClose,
  permitList,
  permitShow,
  permitBriefing,
  permitOverlayForFlow,
  loadReviewGrants,
  summarizePermit,
} from './permit-workflow.js';

// Conventional aliases for integrations that name the operations as verbs.
export {
  permitRequest as createPermitRequest,
  permitRequest as requestPermit,
  permitApprove as approvePermit,
  permitExtensionRequest as requestPermitExtension,
  permitExtensionApprove as approvePermitExtension,
  permitWithdraw as withdrawPermit,
  permitClose as closePermit,
  permitList as listPermits,
  permitShow as getPermit,
  permitShow as auditPermit,
  permitBriefing as permitHandoverBriefing,
} from './permit-workflow.js';

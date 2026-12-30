// Successful tool results and positive observations used in nested results or probes.
export const OK_LIKE = Object.freeze([
  "OK", "ACTIVE", "OBSERVED", "UNCHANGED", "ALERT_OBSERVED", "HISTORY_OBSERVED",
  "NORMALIZED_SAMPLE_OBSERVED", "OVERRIDE_SAVED", "RANGE_SAVED", "SAVED_AND_ASSIGNED",
  "NATIVE_PLAN", "HTTP", "active"
]);

const contract = (classification, retry, next) => Object.freeze({class: classification, retry, next});
const invalid = contract("invalid_argument", "after_fix", "Correct the arguments before trying again.");
const denied = contract("denied", "never", "Stop because this request is not permitted.");
const isolation = contract("isolation_unproven", "after_observe", "Observe again to check whether credential isolation can be confirmed.");
const signIn = contract("auth_required", "after_user", "Ask the person to complete sign-in.");
const register = contract("auth_required", "after_user", "Ask the person to register the site before signing in.");
const control = contract("auth_required", "after_user", "Ask the person to return control.");
const observe = "The action may have been carried out and must not be repeated before observing the page.";
const unverified = contract("effect_unverified", "after_observe", observe);
const stale = contract("stale_reference", "after_observe", "Observe the page again to obtain fresh references.");
const loading = contract("loading", "after_wait", "Wait for the page to finish loading before trying again.");
const busy = contract("busy", "after_wait", "Wait for the current work to finish before trying again.");
const deadline = contract("deadline", "after_wait", "Wait briefly before trying the call again.");
const dispatchedDeadline = contract("deadline", "after_observe", observe);
const upstream = contract("upstream", "after_wait", "Wait for the upstream service to recover before trying again.");
const unavailable = contract("unavailable", "after_observe", "Check current availability before deciding whether to try again.");
const busyText = "busy_ms says for how long it has been computing. It has not failed and goes on by itself. Wait with browser_ready (wait_ms up to 20000) as often as needed. Do not reload it, navigate to it again or reopen the site: its work would start from the beginning. Tell the person if it stays busy for many minutes.";
const pageBusy = contract("loading", "after_wait", "The page's own code is still working and has not answered yet; " + busyText);
const pageBusyAfterAction = contract("effect_unverified", "after_wait", "The input reached the page, and the page's own code is still working on it; " + busyText + " Do not repeat the action.");
const coveredControl = contract("conflict", "after_observe", "Nothing was sent: something lies over the control, such as an open panel, menu or dialog, or it is outside the view. Observe or preview the page, close what covers it, then act on it again.");
const notASelect = contract("conflict", "after_observe", "Nothing was sent: this list is drawn by the page and has no options to choose by label. Click it (or fill it to narrow the list), observe the page, then click the option.");
const notForRole = contract("invalid_argument", "after_fix", "A control of this role does not take this action. Nothing was sent. Choose an action that fits its role.");
const pageUnresponsive = contract("unavailable", "after_wait", "The page is not answering. Wait briefly and observe again; if it still does not answer, ask the person to close the site and open it again.");
// What is not there for this call, and the call that brings it back.
const notOpen = contract("unavailable", "after_fix", "No site or page of that name is open in this work session. Call site_list for the registered sites and their state, open one with site_login (a desktop with desktop_login), then observe the page it returns.");
const noRoute = contract("unavailable", "after_fix", "This work session has no open site, page or desktop that could serve this call, or this connection does not offer it. Nothing was done. Check with work_list and site_list, open what is missing with site_login or desktop_login, and do not repeat the call unchanged.");
const unsupported = contract("unavailable", "never", "This is not offered for that kind of target. Nothing was done. Use another of the listed tools.");
const reopen = contract("unavailable", "after_observe", "The browser of this site ended or could not start. Check with auth_status, open it again with site_login, and look at the page before repeating anything that may have been carried out.");
const wait = contract("unavailable", "after_wait", "It is not ready yet. Wait briefly, then try the same call again.");
const missing = contract("not_found", "after_fix", "Check the available items and correct the requested target.");
const notObserved = contract("not_found", "after_observe", "Observe again before deciding what to do next.");
const conflict = contract("conflict", "after_observe", "Check the current state before deciding what to do next.");
const limit = contract("limit", "after_fix", "Reduce the request or free capacity before trying again.");

export const STATUS_CONTRACTS = Object.freeze({
  ACCOUNT_DISABLED: contract("denied", "never", "Stop. The account is disabled; someone with authority over it must re-enable it. Do not try again automatically."),
  ACCOUNT_LOCKED: contract("denied", "never", "Stop. The account is locked out; someone with authority over it must unlock it or the lockout must end. Do not try again automatically."),
  ACCOUNT_RESTRICTED: denied,
  ADDRESS_REQUIRED: invalid,
  AMBIGUOUS_SITE: invalid,
  ARTIFACT_EXPIRED: missing,
  ARTIFACT_LIMIT: limit,
  ARTIFACT_READ_BUSY: busy,
  ARTIFACT_UNAVAILABLE: missing,
  ASSIGNMENT_MISMATCH: conflict,
  AUTH_FAILED: signIn,
  AUTH_REQUIRED: signIn,
  AUTH_RESULT_UNKNOWN: contract("effect_unverified", "after_user", "The credentials may have been evaluated. Do not try again automatically; ask the person whether to sign in again."),
  BAD_CONTROL: invalid,
  BAD_FRAME: invalid,
  BAD_SECRET: contract("auth_required", "after_user", "Ask the person to re-enter their credentials."),
  BROWSER_BUSY: busy,
  BROWSER_UNAVAILABLE: reopen,
  BUSY: busy,
  CANCELLED: contract("unavailable", "after_observe", "The call was cancelled. Look at the page before repeating it."),
  CAPTURE_LIMIT: limit,
  CERTIFICATE_MISMATCH: denied,
  CLEANUP_FAILED: unverified,
  CONFLICT: conflict,
  CONNECT_FAILED: upstream,
  CONNECT_TIMEOUT: deadline,
  CONTROL_NOT_OBSERVED: notObserved,
  CONTROL_NOT_READY: control,
  CONTROL_UNAVAILABLE: contract("unavailable", "after_user", "The person holds or is taking the control. Ask them to return it, or ask for it with site_request_control."),
  DEADLINE_REACHED: deadline,
  DESKTOP_OFF: contract("denied", "after_user", "An administrator turned Remote Desktop off. Do not try again by yourself. Browser and Native API work on. Tell the person; only an administrator turns it on."),
  ELEMENT_NOT_ACTIONABLE: contract("conflict", "after_observe", "The control cannot take this action now (disabled, read-only, covered or still moving). Observe the page again; the browser control is still yours, so do not ask the person to return it."),
  DIALOG_NOT_PENDING: notObserved,
  DIALOG_PENDING: contract("busy", "after_observe", "Inspect the pending dialog before taking another action."),
  DIALOG_UNAVAILABLE: unavailable,
  DIALOG_UNKNOWN: unverified,
  DISK_FULL: contract("limit", "after_user", "The disk of the server has no room for this, and nothing was saved. Trying again does not help. Tell the person that an administrator has to free space."),
  DISCONNECTED_BY_SERVER: contract("unavailable", "after_user", "The other side ended the desktop session. Open it again with desktop_login; the person signs in there."),
  DOWNLOAD_CANCELED: unavailable,
  DOWNLOAD_FAILED: upstream,
  EFFECT_BLOCKED: denied,
  EXECUTION_FAILED: unverified,
  FILE_HASH_MISMATCH: invalid,
  FILE_QUOTA: contract("limit", "after_user", "The room for files is full, and nothing was saved. Work that needs no file goes on. Close work that is done or wait until kept files expire; if that is not enough, tell the person that an administrator can give files more room."),
  FILE_TOO_LARGE: limit,
  FILE_TRANSFER_FAILED: upstream,
  FILE_TRANSFER_UNAVAILABLE: unavailable,
  FORBIDDEN: denied,
  HUMAN_CONTROL: control,
  INVALID_CAPTURE: invalid,
  INVALID_DOWNLOAD: invalid,
  INVALID_INPUT: invalid,
  INVALID_OFFSET: invalid,
  LIMIT_EXCEEDED: limit,
  LIST_UNAVAILABLE: unavailable,
  MISSING: missing,
  // Private transport quiescence is not a verified upstream effect.
  NATIVE_CREATION_RECEIPT: contract("effect_unverified", "never", "Do not repeat the native creation. Its private executor must persist the assigned ID and reconcile the original intent using readback."),
  NATIVE_MANUAL_ACK: contract("effect_unverified", "never", "Do not repeat the manual run. Its private executor must persist the acknowledgement; execution is not verified."),
  ACKNOWLEDGED_UNVERIFIED: contract("effect_unverified", "never", "The manual request was acknowledged, not verified as executed. Do not repeat it or treat unrelated history as proof."),
  NATIVE_EFFECT_QUIESCED: contract("effect_unverified", "never", "Do not repeat the native write. Its private executor must reconcile the original intent using readback."),
  NOT_AUTHENTICATING: signIn,
  NOT_FOUND: missing,
  NOT_IMPLEMENTED: unsupported,
  NOT_JSON: upstream,
  NOT_OBSERVED: notObserved,
  NOT_READY: wait,
  NOT_RUN: unavailable,
  NO_LINK: missing,
  NO_RAW_LINK: missing,
  NO_README: missing,
  NO_SEARCH_BOX: missing,
  OBJECT_IN_USE: conflict,
  OBSERVATION_FAILED: upstream,
  OPERATION_TIMEOUT: deadline,
  OUTCOME_UNKNOWN: unverified,
  OUTCOME_UNVERIFIED: unverified,
  PARTIAL: contract("effect_unverified", "after_observe", "Check the step results and stop reason. Do not repeat the batch."),
  OVERRIDE_NOT_SAVED: notObserved,
  PASSWORD_EXPIRED: contract("denied", "never", "Stop. The password has expired or must be changed; the person must change it before signing in. Do not try again automatically."),
  PENDING_READBACK: unverified,
  PRECONDITION_FAILED: conflict,
  PREVIEW_TOO_LARGE: limit,
  PROTOCOL_REJECTED: unavailable,
  RANGE_NOT_SAVED: notObserved,
  READ_DENIED_OR_UNAVAILABLE: unavailable,
  REAUTH_UNAVAILABLE: unavailable,
  REQUEST_ID_IN_USE: conflict,
  RETRY_LATER: busy,
  REVISION_CHANGED: stale,
  ROLE_MISMATCH: denied,
  ROUTE_UNAVAILABLE: noRoute,
  SESSION_BUSY: busy,
  SESSION_GONE: signIn,
  SESSION_LIMIT: limit,
  SESSION_REQUIRED: signIn,
  SITE_BUSY: busy,
  CAPACITY_WAIT: busy,
  SITE_REQUIRED: contract("auth_required", "after_user", "Ask the person to select or register a site."),
  SITE_SERVER_INIT_FAILED: unavailable,
  SITE_UNAVAILABLE: notOpen,
  STALE_REFERENCE: stale,
  STILL_LOADING: loading,
  SURFACE_NOT_OBSERVED: notObserved,
  TARGET_AMBIGUOUS: conflict,
  TARGET_CHANGED: stale,
  TARGET_NOT_FOUND: notObserved,
  TARGET_UNAVAILABLE: unavailable,
  TARGET_UNCONFIRMED: notObserved,
  TENANT_UNCONFIRMED: denied,
  TRANSPORT_CLOSING: wait,
  DEFINITION_UNSUPPORTED: contract("definition_unsupported", "never", "This object is there, but it uses a part of the product that this operation does not support. Nothing was changed. Use the product's own page for it."),
  IN_USE: contract("in_use", "after_fix", "Something still uses this object, so it was not deleted. Remove that use first, then plan again."),
  UPSTREAM_REFUSED: contract("upstream_refused", "after_fix", "The product refused this request and the object is unchanged. Read product_message, then plan a corrected change."),
  MUST_BE_INACTIVE: contract("must_be_inactive", "after_fix", "Disable this ATH first, then plan the change again."),
  OPERATION_UNAVAILABLE_ON_BUILD: contract("operation_unavailable_on_build", "never", "This operation is not available on this product build. Other approved read operations remain available."),
  UNSUPPORTED_BUILD: contract("unsupported_build", "never", "This build is not supported by the Native API."),
  UNVERIFIED_OPERATION: unverified,
  UPLOAD_FAILED: unverified,
  UPLOAD_MULTIPLE_UNSUPPORTED: invalid,
  UPLOAD_TARGET_UNSUPPORTED: invalid,
  UPSTREAM_ERROR: upstream,
  UPSTREAM_TIMEOUT: upstream,
  VALIDATION_FAILED: invalid,
  VIEWER_UNAVAILABLE: unavailable,
  WRITE_IN_PROGRESS: contract("busy", "after_observe", "Check the result of the pending write before taking another action.")
});

export function errorContract(status, data) {
  if (OK_LIKE.includes(status)) return undefined;
  if (status === "AUTH_REQUIRED" && data?.reason === "site_registration_required") return register;
  if (status === "FORBIDDEN" &&
      (data?.credential_isolation === "unavailable" || data?.reason === "credential_isolation_unavailable")) return isolation;
  if (status === "BROWSER_UNAVAILABLE" && data?.reason === "page_unresponsive") return pageUnresponsive;
  if (status === "STILL_LOADING" && data?.reason === "page_busy") return pageBusy;
  if (status === "OUTCOME_UNVERIFIED" && data?.reason === "page_busy") return pageBusyAfterAction;
  if (status === "ELEMENT_NOT_ACTIONABLE" && data?.reason === "covered_or_off_screen") return coveredControl;
  if (status === "ELEMENT_NOT_ACTIONABLE" && data?.reason === "not_a_select") return notASelect;
  if (status === "INVALID_INPUT" && data?.reason === "action_not_for_role") return notForRole;
  if ((status === "DEADLINE_REACHED" || status === "OPERATION_TIMEOUT") &&
      ["dispatched", "unknown"].includes(data?.effect)) return dispatchedDeadline;
  if (Object.hasOwn(STATUS_CONTRACTS, status)) return STATUS_CONTRACTS[status];
  if (typeof status === "string" && status.startsWith("INVALID_")) return invalid;
  // Unrecognized adapter statuses get conservative advice without echoing adapter data.
  return unavailable;
}

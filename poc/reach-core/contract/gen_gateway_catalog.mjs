import {workOperation} from "../../mcp/dp_mcp_tools.mjs";
import {writeFileSync} from "node:fs";
import {listToolProfiles} from "../../mcp/contract/snapshot.mjs";
import {OK_LIKE, STATUS_CONTRACTS, errorContract} from "../../mcp/error_contract.mjs";
import {publicNativeOperations} from "../../mcp/public_native_operations.mjs";

export async function gatewayCatalog() {
  const profiles = await listToolProfiles();
  const fixture = JSON.stringify({
    work_operation: workOperation,
    profiles: Object.fromEntries(Object.entries(profiles).map(([name, profile]) => [name, profile.tools])),
    handshakes: Object.fromEntries(Object.entries(profiles).map(([name, {server, capabilities, instructions}]) => [name, {server, capabilities, instructions}])) ,
    nativeCatalog: JSON.stringify(publicNativeOperations),
    okLike: OK_LIKE,
    statuses: STATUS_CONTRACTS,
    special: {
      register: errorContract("AUTH_REQUIRED", {reason:"site_registration_required"}),
      isolation: errorContract("FORBIDDEN", {credential_isolation:"unavailable"}),
      pageUnresponsive: errorContract("BROWSER_UNAVAILABLE", {reason:"page_unresponsive"}),
      pageBusy: errorContract("STILL_LOADING", {reason:"page_busy"}),
      pageBusyAfterAction: errorContract("OUTCOME_UNVERIFIED", {reason:"page_busy"}),
      dispatchedDeadline: errorContract("OPERATION_TIMEOUT", {effect:"unknown"}),
      invalid: errorContract("INVALID_FIXTURE"),
      fallback: errorContract("UNKNOWN_FIXTURE"),
    },
  }) + "\n";
  return fixture;
}

if (import.meta.main) {
  const data = await gatewayCatalog();
  if (process.argv.includes("--write")) {
    writeFileSync(new URL("./gateway_catalog.json", import.meta.url), data);
  } else {
    process.stdout.write(data);
  }
}

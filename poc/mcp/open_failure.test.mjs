import assert from "node:assert/strict";
import {test} from "node:test";
import {OPEN_FAILURE_CAUSES,OPEN_FAILURE_STAGES,openFailureCause} from "./open_failure.mjs";

const coded=code=>Object.assign(Error("leak https://x.example/p?token=leak"),{code});

test("policy refusals are named by their code",()=>{
 assert.equal(openFailureCause(coded("DP_ADDRESS_UNRESOLVED")),"address_unresolved");
 assert.equal(openFailureCause(coded("DP_ADDRESS_FORBIDDEN")),"address_refused");
 assert.equal(openFailureCause(coded("DP_ADDRESS_INVALID")),"address_refused");
 assert.equal(openFailureCause(coded("DP_TLS_UNREACHABLE")),"tls_unreachable");
 assert.equal(openFailureCause(coded("DP_TLS_UNTRUSTED")),"tls_untrusted");
 assert.equal(openFailureCause(coded("SESSION_STATE_APPLY_FAILED")),"restore_failed");
});

test("allocator, launch and navigation failures are named by what they say",()=>{
 assert.equal(openFailureCause(Error("Trusted Playwright allocator configuration required")),"allocator_config");
 assert.equal(openFailureCause(Error("browserType.launchPersistentContext: Executable doesn't exist at /x")),"browser_launch");
 assert.equal(openFailureCause(Error("page.goto: net::ERR_CERT_AUTHORITY_INVALID at https://x/")),"navigation_certificate");
 assert.equal(openFailureCause(Error("page.goto: net::ERR_NAME_NOT_RESOLVED at https://x/")),"navigation_dns");
 assert.equal(openFailureCause(Error("page.goto: net::ERR_CONNECTION_REFUSED at https://x/")),"navigation_network");
});

test("anything else, including non-errors, is other and the answer is always a listed word",()=>{
 for(const value of [Error("something else"),{},null,undefined,"text",42,Object.assign(Error("x"),{code:"EACCES"}),{message:{}}])
  assert.equal(openFailureCause(value),"other");
 for(const value of [coded("DP_TLS_UNTRUSTED"),Error("net::ERR_X"),Error("y")])
  assert.ok(OPEN_FAILURE_CAUSES.includes(openFailureCause(value)));
 assert.deepEqual([...OPEN_FAILURE_STAGES],["validate","prepare","begin","binding","restoration"]);
});

test("C30 a page that does not answer in time is named a navigation timeout, not other",()=>{
 const timeout=Object.assign(Error("page.goto: Timeout 15000ms exceeded.\nCall log:\n  - navigating to \"https://x.example/\""),{name:"TimeoutError"});
 assert.equal(openFailureCause(timeout),"navigation_timeout");
 assert.ok(OPEN_FAILURE_CAUSES.includes("navigation_timeout"));
 // A timeout that is not a navigation (a script, a locator) is still other: the page is not to blame for it.
 assert.equal(openFailureCause(Object.assign(Error("locator.click: Timeout 5000ms exceeded."),{name:"TimeoutError"})),"other");
});

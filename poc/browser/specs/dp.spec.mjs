import {test, expect} from "@playwright/test";
import {allowedRequest, settings} from "../surface_probe.mjs";

// This suite does not authenticate or submit a credential.
// Only the approved product root and read-only native status are accessed.
test("actual DP native login entry and unauthenticated status", async({page,context},info)=>{
  const origin=info.project.metadata.origin;
  if(!origin) throw new Error("Explicit ISOC_TEST_ORIGIN is required for the live DP project.");
  settings(origin);
  await context.route("**/*",r=>allowedRequest(origin,r.request().url(),
    r.request().method(),r.request().resourceType())?r.continue():r.abort());
  await context.routeWebSocket("**/*",ws=>ws.close());
  await page.goto(origin+"/",{waitUntil:"domcontentloaded"});
  await expect(page.locator("input[name=username]")).toBeVisible();
  await expect(page.getByRole("button",{name:"Next",exact:true})).toBeVisible();
  expect(new URL(page.url()).origin).toBe(origin);
  expect(new URL(page.url()).pathname).toBe("/login");
  const state=await page.evaluate(async expected=>{
    if(location.origin!==expected) return null;
    const r=await fetch("/auth/is_authenticated",{credentials:"same-origin",redirect:"error",cache:"no-store"});
    if(!r.ok)return null;
    const data=await r.json();
    return data.isAuthenticated;
  },origin);
  expect(state).toBe(false);
  const protectedStatus=await page.evaluate(async expected=>{
    if(location.origin!==expected) return null;
    const r=await fetch("/auth/getcurrentuser",{credentials:"same-origin",redirect:"error",cache:"no-store"});
    return r.status;
  },origin);
  expect([401,403]).toContain(protectedStatus);
});

test("actual DP identifier stage transitions without a password submission",async({page,context},info)=>{
  const origin=info.project.metadata.origin;
  if(!origin) throw new Error("Explicit ISOC_TEST_ORIGIN is required.");
  const identifier=process.env.ISOC_TEST_IDENTIFIER;
  if(!identifier) throw new Error("Explicit designated lab identifier required for the stage-only test.");
  let blockedWrites=0;
  let credentialSubmitAttempts=0;
  await context.route("**/*",r=>{
    const req=r.request();
    if(!["GET","HEAD"].includes(req.method())) {
      blockedWrites++;
      if(new URL(req.url()).pathname==="/local/login/callback") credentialSubmitAttempts++;
    }
    return allowedRequest(origin,req.url(),req.method(),req.resourceType())?r.continue():r.abort();
  });
  await context.routeWebSocket("**/*",ws=>ws.close());
  await page.goto(origin+"/",{waitUntil:"domcontentloaded"});
  await page.locator("input[name=username]").fill(identifier);
  await page.getByRole("button",{name:"Next",exact:true}).click();
  await expect(page.getByRole("button",{name:"Sign In",exact:true})).toBeVisible();
  await expect(page.locator("input[name=password]")).toBeVisible();
  await expect(page.locator("input[name=password]")).toBeEmpty();
  await expect(page.getByRole("button",{name:"Sign In",exact:true})).toBeDisabled();
  // All non-read requests remain blocked, including any attempted login.
  expect(credentialSubmitAttempts).toBe(0);
  console.log(JSON.stringify({blocked_nonread_requests:blockedWrites,credential_submit_attempts:credentialSubmitAttempts}));
});

test("actual DP versioned read catalog denies anonymous protected read",async({page,context},info)=>{
  const origin=info.project.metadata.origin;
  if(!origin) throw new Error("Explicit approved DP origin required.");
  await context.route("**/*",r=>allowedRequest(origin,r.request().url(),
    r.request().method(),r.request().resourceType())?r.continue():r.abort());
  await context.routeWebSocket("**/*",ws=>ws.close());
  await page.goto(origin+"/",{waitUntil:"domcontentloaded"});
  await expect(page.locator("input[name=username]")).toBeVisible();
  await expect(page.getByRole("button",{name:"Next",exact:true})).toBeVisible();
  await expect(page).toHaveURL(origin+"/login");
  const {createReadProof}=await import("../read_catalog.mjs");
  const proof=createReadProof(page,origin);
  expect(await proof.status()).toEqual({authenticated:false});
  expect(await proof.verifyLoggedOutDenial()).toEqual({denied:true});
});

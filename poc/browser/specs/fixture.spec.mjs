import {test, expect} from "@playwright/test";
import {allowedRequest,classifyInitialSurface} from "../surface_probe.mjs";

test("initial identifier stage, then native password stage in synthetic UI",async({page,context})=>{
  const origin="https://fixture.invalid";
  await context.route("**/*",async route=>{
    const r=route.request();
    if(!allowedRequest(origin,r.url(),r.method(),r.resourceType())) return route.abort();
    await route.fulfill({contentType:"text/html",body:
      '<!doctype html><form><input name="username"><input name="password" type="password" hidden><button type="button" onclick="document.querySelector(\'[name=password]\').hidden=false;this.hidden=true;document.querySelector(\'[data-next]\').hidden=false">Next</button><button data-next type="button" hidden>Sign In</button></form>'});
  });
  await page.goto(origin);
  const user=page.locator("input[name=username]");
  const pass=page.locator("input[name=password]");
  const next=page.getByRole("button",{name:"Next",exact:true});
  await expect(user).toBeVisible();
  await expect(pass).toBeHidden();
  await expect(next).toBeVisible();
  expect(classifyInitialSurface({root_navigation:true,username_field:true,next_button:true,
    password_field_present:true,password_field_visible:false}).preflight).toBe(true);
  await user.fill("synthetic-account");
  await next.click();
  await expect(pass).toBeVisible();
  await expect(page.getByRole("button",{name:"Sign In",exact:true})).toBeVisible();
});

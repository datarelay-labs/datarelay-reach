import { defineConfig } from "@playwright/test";
import { settings } from "./surface_probe.mjs";

const target = process.env.ISOC_TEST_ORIGIN;
const live = target ? settings(target, process.env.ISOC_TEST_SPKI || "") : null;
export default defineConfig({
  testDir: "./specs",
  timeout: 45000,
  expect: {timeout:15000},
  fullyParallel:false,
  workers:1,
  retries:0,
  reporter:"list",
  outputDir: "test-results",
  use: {
    headless:true,
    browserName:"chromium",
    launchOptions:{chromiumSandbox:true,
      args:["--no-proxy-server",...(live?.pin?["--ignore-certificate-errors-spki-list="+live.pin]:[])]},
    serviceWorkers:"block",
    acceptDownloads:false,
    ignoreHTTPSErrors:false,
    trace:"off",
    screenshot:"off",
    video:"off",
  },
  projects: [
    {name:"fixture",testMatch:["fixture.spec.mjs","catalog.fixture.spec.mjs","batch.fixture.spec.mjs","roles.fixture.spec.mjs","chart.fixture.spec.mjs","oauth.fixture.spec.mjs"]},
    {name:"dp",testMatch:"dp.spec.mjs",metadata:{origin:live?.origin||null}},
  ],
});

// The browser worker as it is, but with a browser that takes its time to give its state: what a loaded host does now and then,
// every time. A save of a sign-in is then under way for a known while after the person has handed the browser back.
import { chromium } from "../../../../../browser/node_modules/playwright/index.mjs";

const HELD_MS = 1200;
const slow = context => {
  const state = context.storageState.bind(context);
  context.storageState = async options => { await new Promise(resolve => setTimeout(resolve, HELD_MS)); return state(options); };
  return context;
};
const launch = chromium.launch.bind(chromium), persistent = chromium.launchPersistentContext.bind(chromium);
chromium.launchPersistentContext = async (...given) => slow(await persistent(...given));
chromium.launch = async (...given) => {
  const browser = await launch(...given), open = browser.newContext.bind(browser);
  browser.newContext = async (...asked) => slow(await open(...asked));
  return browser;
};
await import("../../../../../worker-host/worker_main.mjs");

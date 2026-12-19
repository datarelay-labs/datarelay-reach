// Mirrors the Chromium disabledFeatures list in Playwright 1.63.0.
export const playwrightDefaultDisabledFeatures=Object.freeze([
 "AvoidUnnecessaryBeforeUnloadCheckSync",
 "DestroyProfileOnBrowserClose",
 "DialMediaRouteProvider",
 "GlobalMediaControls",
 "HttpsUpgrades",
 "LensOverlay",
 "MediaRouter",
 "PaintHolding",
 "ThirdPartyStoragePartitioning",
 "BlockOriginHeaderModificationOnRedirect",
 "Translate",
 "AutoDeElevate",
 "OptimizationHints",
 "msForceBrowserSignIn",
 "msEdgeUpdateLaunchServicesPreferredVersion",
]);

// Chromium uses the last switch, so include Playwright’s defaults in the override.
export const acceptCHFrameSwitch="--disable-features="+[...playwrightDefaultDisabledFeatures,"AcceptCHFrame"].join(",");

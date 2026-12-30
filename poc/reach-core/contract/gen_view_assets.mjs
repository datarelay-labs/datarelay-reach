import {writeFileSync} from "node:fs";
import {brand, siteReasons, addressWarning, expiredHtml, genericLoginHtml, loginHtml, loginCss, loginScriptFor, liveHtml, liveScript, desktopHtml, desktopScript, viewerHeartbeatMs} from "../../mcp/native_login_view.mjs";

export async function viewerAssets() {
  const fixture = JSON.stringify({
    brand, siteReasons, addressWarning, expiredHtml,
    html: loginHtml,
    genericHtml: genericLoginHtml,
    css: loginCss,
    script: loginScriptFor("/REACH_VIEW_CONTINUATION"),
    genericScript: loginScriptFor("/REACH_VIEW_CONTINUATION", true),
    secondaryScript: loginScriptFor(null, true),
    liveHtml, liveScript, desktopHtml, desktopScript,
    heartbeatMs: viewerHeartbeatMs,
  }) + "\n";
  return fixture;
}

if (import.meta.main) {
  const data = await viewerAssets();
  if (process.argv.includes("--write")) {
    writeFileSync(new URL("./viewer_assets.json", import.meta.url), data);
  } else {
    process.stdout.write(data);
  }
}

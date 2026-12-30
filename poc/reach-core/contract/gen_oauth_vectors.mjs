import {createRequire} from "node:module";
import {pathToFileURL} from "node:url";
import {createHash} from "node:crypto";
import {writeFileSync} from "node:fs";
import {createRedirectPolicy} from "../../mcp/redirect_policy.mjs";
import {createEnrollmentProvider} from "../../mcp/enrollment_provider.mjs";

export async function oauthVectors() {
  const requireMcp = createRequire(new URL("../../mcp/package.json", import.meta.url));
  const {createOAuthMetadata} = await import(pathToFileURL(requireMcp.resolve("@modelcontextprotocol/sdk/server/auth/router.js").replace("/dist/cjs/", "/dist/esm/")));
  const {verifyChallenge} = requireMcp("pkce-challenge");
  const resource = "https://fixture.invalid/mcp";
  const issuer = new URL(resource).origin;
  const configured = ["https://client.invalid/callback", "http://localhost/callback"];
  const policy = createRedirectPolicy(configured);
  const callbacks = [
    ["https://client.invalid/callback", "https://client.invalid/callback"],
    ["https://client.invalid/callback", "https://client.invalid/callback?next=1"],
    ["https://client.invalid/callback", "https://client.invalid:443/callback"],
    ["https://client.invalid/callback", "https://client.invalid/callback#"],
    ["https://client.invalid/callback", "https://user@client.invalid/callback"],
    ["https://chatgpt.com/connector/oauth/Ab-c_03", "https://chatgpt.com/connector/oauth/Ab-c_03"],
    ["https://chatgpt.com/connector/oauth/Ab-c_03", "https://chatgpt.com/connector/oauth/%2E"],
    ["http://127.0.0.1:5014/cb", "http://127.0.0.1:5421/cb"],
    ["http://127.0.0.1:5014/cb", "http://localhost:5421/cb"],
    ["http://127.0.0.1:5014/cb", "http://127.0.0.1:5421/cb/"],
    ["http://127.0.0.1:5014/cb", "http://127.0.0.1:0/cb"],
    ["http://127.0.0.1:5014/cb", "http://0x7f000001:5421/cb"],
    ["http://[::1]:5014/cb", "http://[::1]:5421/cb"],
  ].map(([registered, requested]) => ({
    registered, requested, allowed: policy.callbackAllowed(requested),
    bound: policy.registeredCallbackAllowed([registered], requested),
  }));
  const verifier = "M".repeat(43);
  const challenge = createHash("sha256").update(verifier).digest("base64url");
  const pkce = await Promise.all([challenge, challenge.replace(/^./, "X"), challenge + "="].map(async challenge => ({
    verifier, challenge, valid: await verifyChallenge(verifier, challenge),
  })));
  const discovery = [];
  for (const cimd of [false, true]) {
    const enrollment = createEnrollmentProvider({resource, allowedRedirects: configured, clientMetadata: cimd ? {} : false, approve: async () => false});
    try {
      // The same SDK construction and public issuer overrides as browser_gateway.mjs.
      const metadata = createOAuthMetadata({provider: enrollment.provider, issuerUrl: new URL(issuer + "/"),
        resourceServerUrl: new URL(resource), scopesSupported: ["mcp:tools"]});
      discovery.push({cimd, authorization: {...metadata, issuer, token_endpoint_auth_methods_supported:["none"],
        revocation_endpoint_auth_methods_supported:["none"], authorization_response_iss_parameter_supported:true,
        ...(enrollment.clientMetadataSupported ? {client_id_metadata_document_supported:true} : {}),
      }, protectedResource: {resource, authorization_servers:[issuer], bearer_methods_supported:["header"], scopes_supported:["mcp:tools"]}});
    } finally {
      await enrollment.close();
    }
  }
  const vectors = JSON.stringify({resource, configured, callbacks, pkce, discovery}, null, 2) + "\n";
  return vectors;
}

if (import.meta.main) {
  const data = await oauthVectors();
  if (process.argv.includes("--write")) {
    writeFileSync(new URL("./oauth_vectors.json", import.meta.url), data);
  } else {
    process.stdout.write(data);
  }
}

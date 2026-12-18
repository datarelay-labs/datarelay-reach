// The MCP fixture measures complete POSTs. Use a fresh client-facing socket
// for each so a server idle close cannot race the next non-idempotent request.
export const fixtureMcpPostHeaders=Object.freeze({Connection:"close"});

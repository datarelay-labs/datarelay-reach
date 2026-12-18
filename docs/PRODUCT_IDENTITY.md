# DataRelay Reach — product identity and compatibility migration

## O-23 product family integration (planned)
Reach is the proposed fourth Foundation consumer. Reuse common brand, shell, authentication and administration UX; Reach owns Applications, AI Clients, Sessions, Artifacts and application execution. See [O-23](PORTAL_AUTHENTICATION_CONTRACT.md).

Owner-selected product identity: **DataRelay Reach (DR Reach)**, Universal AI Application Access Gateway. Canonical repository: [datarelay-labs/datarelay-reach](https://github.com/datarelay-labs/datarelay-reach), repository ID 1475796375. Formerly named Stellar Cyber ISOC MCP / ISOC Universal Browser MCP. The transfer preserves Git history, Issue #2 and PR #92.

## Scope and authoritative documents

The current Rev20 browser milestone and its acceptance requirements remain in PROJECT_CHARTER, PRODUCT_SPEC, DESIGN, ROADMAP and TEST_PLAN. Browser and Windows Native RDP via IronRDP form the standalone Universal Access Platform gate. The optional Stellar Cyber Native API Plugin follows that gate; RDP and Native API completion must not be inferred from product branding. M-RUST remains deferred under its existing roadmap decision. External AI owns reasoning and reporting.

## Naming and compatibility

Use DataRelay Reach in current product-facing titles, UI, descriptions, design and operational documentation. Use the canonical repository slug for current links and coordination. Historical evidence, immutable commit IDs, real application names and third-party integration names must remain accurate; historical evidence pointers may update repository URLs without changing their target revision.

The following existing technical identifiers intentionally remain until a separately authorized, tested compatibility migration:

| Category | Existing identifier or example | Reason |
|---|---|---|
| Network / OAuth | dp.isoc.ooo, existing MCP resource and registered client metadata; aio.isoc.ooo and remote.isoc.ooo:6002 target origins | Keep established connector and application access |
| Deployment | isoc-mcp-dev.service, deploy/isoc-mcp-playwright.service.example, /etc/isoc-mcp, /var/lib/isoc-mcp, existing dev worktree paths | Preserve runtime and encrypted state; coordinate service cutover |
| Protocol / storage | ISOC_* environment variables, __Host-isoc_* cookies, x-isoc-* headers, isoc-* temporary profile/relay identifiers, hash/AAD labels and proxy identifiers | Preserve existing behavior, authentication and cleanup |
| MCP metadata | Existing serverInfo names, tool names/descriptions and catalog digest | Coordinate client discovery, refresh and regression before changing |
| Rust candidate | isoc-core-poc / isoc_core_poc | Existing crate and parity contracts; rename only as a bounded tested build migration, not as M-RUST activation |

This register is not permission to change production, authorization, domains, credentials, or to release. Do not rewrite historical evidence or Git history. Current dev access: DataRelay MCP endpoint dev-dratlas maps to OS hostname dev-atlas. The canonical active development branch is codex/remaining-goal-20261130; the default main branch remains the earlier baseline until the existing PR is accepted.

## Continuation

Use the current ACTIVE Issue #2, exact Git/worktree/PR/CI evidence and ROADMAP. Resume unfinished implementation and real-client verification when authorized by the owner; do not reconstruct or repeat completed work merely because the project name changed.

## RDP identity
Owner decision 2026-12-12 (O-12): IronRDP is the sole Windows RDP engine. Replace the browser-mediated RDP architecture directly; no parallel provider, interim compatibility mode or fallback. Preserve generic Web capabilities. This is the final target, not implementation or release evidence.

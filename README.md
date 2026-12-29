# DataRelay Reach

**Planned O-23:** Foundation-backed login, shared Administration and personal Applications, AI Clients, Sessions, Artifacts. One shared MCP endpoint; individual grants, compatible Browser/Native API auth reuse and independent supported engines. [Design and roadmap](docs/PORTAL_AUTHENTICATION_CONTRACT.md). Not yet implemented.

**Universal AI Application Access Gateway.** The current Chromium browser milestone supports public and authenticated web application interaction. The standalone platform gate also covers Windows Native RDP via IronRDP (target, not yet qualified); the optional Stellar Cyber Native API Plugin follows that gate. See ROADMAP for qualification status.

One MCP connects AI clients to Chromium web applications, native Windows RDP (IronRDP target), and later optional product APIs. Use it for document search, public browsing, authenticated application navigation, content extraction, native interaction and original evidence. AI clients own planning, reasoning and report authoring.

Current product: Rev20. Hybrid semantic/visual and adaptive observations are the core. Central Linux service first, ten concurrent users. Representative first qualification: actual Stellar Cyber Docs and DP UI with user-requested reports, then ordinary and complex authorized UI operations. After the standalone Browser/IronRDP gate and optional Stellar Cyber Native API plugin, O-13 sequences automatic verified read API discovery and adaptive Browser/API access. See ROADMAP; these are target capabilities, not currently qualified functionality.

Owner decision 2026-12-12 (O-12): IronRDP is the sole Windows RDP engine. Replace the browser-mediated RDP architecture directly; no parallel provider, interim compatibility mode or fallback. Preserve generic Web capabilities. This is the final target, not implementation or release evidence.

## Read in order
- [Product identity and compatibility migration](docs/PRODUCT_IDENTITY.md)
- [Charter](docs/PROJECT_CHARTER.md), [decisions](docs/DECISIONS.md), [requirements](docs/PRODUCT_SPEC.md)
- [Design](docs/DESIGN.md), [roadmap](docs/ROADMAP.md), [browser capabilities](docs/UNIVERSAL_BROWSER.md)
- [Test plan](docs/TEST_PLAN.md), [acceptance](docs/P5_ACCEPTANCE.md), [owner guide](docs/P5_OWNER_GUIDE_KO.md)
- [Installation for customers](docs/INSTALLATION.md), [what Reach does not do](docs/LIMITS.md)
- [Service boundary](docs/SECURITY.md), [deployment](deploy/README.md), [developer checks](poc/README.md)

Read AGENTS.md and .engineering/project.yaml first for development. Follow the active Issue #2 and PR #92. Implementation and actual qualification are not complete; see ROADMAP. No production/release authorization.

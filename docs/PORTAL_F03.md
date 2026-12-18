# Reach portal implementation boundary

F03 extends the existing server-rendered member console. This branch is unqualified. The console remains the sign-in and viewer entry point. No second shell, client authentication authority or browser token store was added.

## Foundation production gate

**BLOCKED.** Reach at `cf1de599` and coordination Issue #2 did not identify an approved, installable SDK family. The inventory's private `0.1.0-dev` workspace and source commit are insufficient to resolve a distribution or generate a consumer lock. Registry availability is unverified. The owner must identify the approved GitHub Packages artifact, exact family and integrity, public export/type manifest, peer and build requirements, consumer lock or approved resolution procedure, and evidence of Control → Link → Grant acceptance and publication approval. No source checkout or speculative install is part of this change.

Before wiring ProductShell, AuthLayout or AdministrationHub, verify the artifact's root, ui, shell, auth, admin, contracts, tokens, icons and styles.css exports against the published manifest, then build the approved consumer from its frozen lock. Verify the SDK AuthAdapter and AccountsAdapter signatures before mapping. The Rust Portal trait is a Reach interface only. No Foundation conformance, package compatibility or release claim follows from compiling it.

## Server interface

All paths below except the public documents and CSS are under `/native-login/member`. Console sessions use MemberAuth and the existing invitation, consent, sign-out and rotation rules. Cookie renewal and same-origin POST validation stay in the gateway. Responses use no-store, CSP and escaped values. Never log form bodies, viewer redirects or authentication headers.

| View | Data and allowed operations |
| --- | --- |
| GET /reach and /reach/docs at the gateway root | Static product and setup guide with member entry. No state lookup. |
| GET / and POST /session, /logout | Invitation sign-in and existing consent resume. No self-registration or password management. |
| GET /portal/overview | Ready count excludes unverified restores. Attention links select a registration UUID. |
| GET / and POST /target, /batch, /sites | Application registration, edit, network validation, login, close, disconnect and removal. Network validation establishes no account identity. |
| GET /portal/clients | Common endpoint, setup, client digest, opaque grant ID, scope and expiry. No raw client metadata or bearer material. |
| GET /portal/sessions | Owned open Work and browser control, member desktop status and control. |
| GET /portal/files | List accessible live stores separately from retained member evidence. Unknown coverage stays unknown. |
| GET /portal/administration | Four fixed read-only groups. Member capacity and engine availability only. No operator actions or cross-member visibility. |
| GET /portal/target | Existing trusted pending links, website reconnect, desktop one-use login and human handback state. Only the trusted viewer can return input. |

POST /portal accepts a bounded URL-encoded form with action, id, generation, work and site. Revoke, end, desktop close, desktop login replacement and delete require explicit confirmation. Only the authenticated actor selects ownership. Core matches grant extra to member and invitation fingerprint under the grant lock. Revoke removes that grant's access, refresh and replay entries, cancels its refresh and persists through Enrollment. A failed save reports an unknown outcome. Closing a Work resolves its recorded principal server-side and closes only that Work. Desktop operations resolve the actor's exact target ID.

Acquire streams an attachment. Each chunk checks the active session, scoped store, expiry and Work generation. Retain moves a supported capture through EvidenceVault. Delete discards the selected item and invalidates a durable record before removal. Member evidence has member and site scope after retention. The old vault does not supply original Work or source coverage. Never invent either field. Native capability defaults off. Neither a DP label nor a ready browser proves a provider subject. No new cross-Work credential reuse or automated handback is enabled.

## Migration and rollback

Use the existing StateStore snapshot/backup procedure before rollout. On read, legacy registered-sites arrays remain unchanged. The next transactional write emits application version 1 on each row, Browser enabled and Native candidate only for DP. The reader rejects duplicate UUIDs, unknown versions, extra flags and inconsistent combinations. No worker is opened by schema migration. The member key, UUID, origin and account label remain distinct even for duplicate origins. Saved session envelopes and OAuth grants retain their original formats. Disconnect advances the registration revision and removes its own sealed sign-in in one transaction.

For rollback stop writes under the existing operator procedure, verify the snapshot, and return to the previous Rust reader. It ignores the additive application field and reserializes legacy Site rows. The rollback fixture tests both directions. Restore a prior snapshot only under approved recovery procedures and reconcile subsequent revocations and deletions first. Node rollback and real migration remain unqualified.

## F04 integration

F01 contract read at `ea60103aea214831aa225b97170ea1cd0c4c19cd`. Keep its member-aware WorkRegistry fence. Portal derives Scope from an owned Record, never from form values. Reconcile workers.rs, desktop.rs, evidence.rs, runtime.rs and lib.rs with #92. This branch has member-target desktop sessions and member-site retained evidence. Work-specific desktop routing, preserved provenance and provider-confirmed subjects require the corresponding authoritative contracts. F02 must supply the reviewed Native capability and verified account binding before enabling it. Until then Core-only Browser and configured desktop services run independently. No operator membership authority exists in MemberRecord.

Q1/Q2 still cover the integrated candidate, actual SDK, sign-in, mobile and keyboard behavior, stale generations, live provider equivalence, revocation races, restart and rollback, required user gates, regression and load.

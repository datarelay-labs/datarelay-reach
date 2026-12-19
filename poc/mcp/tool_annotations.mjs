// Reviewed MCP tool annotations (MCP 2025-03-26 ToolAnnotations). Clients may use them to decide which calls need a
// person's approval, so each value describes what the tool can really do. A tool is read-only only when it changes
// nothing in the browser, the registry or the artifact store. Anything that clicks, types, submits, navigates, ends a
// session or can replace one is marked as changing things; anything not listed here is left unannotated, which the
// protocol treats as "not read-only, may be destructive".
const entry=(title,readOnlyHint,destructiveHint,idempotentHint,openWorldHint)=>
 Object.freeze({title,readOnlyHint,destructiveHint,idempotentHint,openWorldHint});

export const toolAnnotations=Object.freeze({
 // Read the current page, the registry or stored artifacts.
 auth_status:entry("Check sign-in status",true,false,true,false),
 site_list:entry("List sites",true,false,true,false),
 artifact_list:entry("List captures and files",true,false,true,false),
 artifact_fetch:entry("Fetch a stored file",true,false,true,false),
 artifact_view:entry("View a stored capture",true,false,true,false),
 browser_snapshot:entry("Inspect the page",true,false,true,true),
 browser_observe:entry("Observe the page",true,false,true,true),
 browser_inspect_ref:entry("Inspect an element",true,false,true,true),
 browser_preview:entry("Preview the page",true,false,true,true),
 browser_ready:entry("Wait for the page to settle",true,false,true,true),
 // Native API helper tools: readbacks of one tenant through the pinned Native API carrier.
 native_inspect_object:entry("Read a Case, Alert or Dashboard",true,false,true,true),
 native_search_events:entry("Search events",true,false,true,true),
 native_count_events:entry("Count events",true,false,true,true),
 native_preview_query:entry("Preview a saved query",true,false,true,true),
 native_post_install_audit:entry("Read installation state",true,false,true,true),
 // Change state but only add or move: nothing the person had is removed. Navigating or capturing is not marked destructive:
 // a page is opened or an image stored, and what a site does on a plain GET is outside this server's control; every click,
 // fill or submit goes through the destructive act/batch tools below. Tool annotations describe the underlying
 // operation regardless of any result witnesses.
 browser_navigate:entry("Open a page",false,false,false,true),
 browser_scroll:entry("Scroll the page",false,false,false,true),
 browser_capture:entry("Capture the page",false,false,false,true),
 file_put:entry("Stage a file for upload",false,false,false,false),
 // Moves a stored capture into the member's own evidence store; nothing is removed that the person had and a repeat changes nothing.
 artifact_retain:entry("Keep a capture as evidence",false,false,true,false),
 site_add:entry("Register a site",false,false,false,false),
 // Moves control to the person in the same session; refs and staged files are dropped and the person has a time limit to return.
 site_request_control:entry("Ask the person to take control",false,false,true,true),
  // Operate the real page or session: a click or fill can submit, delete or send; closing ends a session.
 browser_act_ref:entry("Operate an element",false,true,false,true),
 browser_act_point:entry("Operate a point on the page",false,true,false,true),
 // Accepting a confirm can submit or delete what the page asked about; status only reads.
 browser_dialog:entry("Answer a page dialog",false,true,false,true),
 browser_batch:entry("Run page steps",false,true,false,true),
 // authenticate can also be called with signed_out:true, which deletes the saved session of that site.
 authenticate:entry("Check or reset sign-in",false,true,true,false),
 site_login:entry("Sign in to a site",false,true,true,true),
 site_update:entry("Change a site registration",false,true,true,false),
 site_close:entry("Close a site session",false,true,true,false),
 site_remove:entry("Remove a site",false,true,true,false),
 logout:entry("Log out",false,true,true,false),
 // Native product operations.
 search_operations:entry("Search operations",true,false,true,false),
 describe_operation:entry("Describe an operation",true,false,true,false),
 // Promoted Native operations include effect:"write" ones, so the tool as a whole cannot be called read-only.
 execute_operation:entry("Execute an operation",false,true,false,true)
});

export const desktopToolAnnotations=Object.freeze({
 desktop_list:entry("List desktops",true,false,true,false),
 desktop_login:entry("Prepare desktop sign-in",false,false,false,true),
 desktop_close:entry("Close a desktop session",false,true,true,false),
});

export function annotateTools(tools){
 return tools.map(tool=>{
  const annotations=Object.hasOwn(toolAnnotations,tool.name)?toolAnnotations[tool.name]:undefined;
  return annotations?{...tool,annotations}:tool;
 });
}

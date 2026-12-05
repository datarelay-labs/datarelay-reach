import assert from "node:assert/strict";
export const adapterData=/(?:^|\/)(?:dp_ui_api_vocabulary|operation_catalog|discovered_catalog|custom_geo_countries)\.json$/u;
export const adapterFile=specifier=>adapterData.test(specifier)||/(?:^|\/)(?:dp_mcp_tools|dp_adapter|dp_session_auth|dp_browser_surfaces|dp_browser_tools|read_catalog|reviewed_[a-z_]+|public_native_operations|bound_identity|tenant_role_proof|native_chart_proof|[a-z_]+_permit|playwright_policy|post_install_audit|proof_commands|read_gateway|catalog_registry|browser_review_channel|dp_request_labels|download_format)\.mjs$/u.test(specifier);

export function withoutAdapter(forbidden){
 return {
  resolve(specifier,context,next){
   assert.ok(!forbidden(specifier),"adapter resolution: "+specifier);
   return next(specifier,context);
  },
  load(url,context,next){
   assert.ok(!forbidden(url),"adapter loading: "+url);
   return next(url,context);
  }
 };
}

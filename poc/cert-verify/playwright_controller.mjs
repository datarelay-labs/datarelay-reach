// Trusted composition of browser control with the rollback profile.
import {createBrowserController} from "./browser_controller.mjs";
import {sweepStaleFileSpools} from "../browser/file_spool.mjs";
import {openNativeRuntime} from "./runtime_service.mjs";

export function createPlaywrightController({openBinding,...options}){
 return createBrowserController({...options,
   openBinding:openBinding??(async config=>(await import("../browser/playwright_binding.mjs")).openPlaywrightBinding(config)),
   loadReviewed:async config=>(await import("./reviewed_browser_controller.mjs")).createReviewedController(config)});
}

export async function openPlaywrightRuntime({ownerChannel,...options}){
 await sweepStaleFileSpools();
 const controller=createPlaywrightController({...ownerChannel,resource:options.resource,onDiagnostic:options.onDiagnostic??undefined});
 return openNativeRuntime({...options,controller});
}

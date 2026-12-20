// Trusted composition of browser control with the Universal Browser binding.
import {createBrowserController} from "./browser_controller.mjs";
import {sweepStaleFileSpools} from "../browser/file_spool.mjs";
import {openWorkerBinding} from "../worker-host/binding_proxy.mjs";
import {createWorkerBackend} from "../worker-host/worker_backend.mjs";
import {createDpTargetPolicy} from "../mcp/dp_target.mjs";
import {openNativeRuntime} from "./runtime_service.mjs";

export function createPlaywrightController({openBinding,...options}){
 const workerBackend=createWorkerBackend({openWorker:config=>openWorkerBinding({...config,
   resolveDestination:config.resolveDestination??createDpTargetPolicy().resolveDestination})});
 return createBrowserController({...options,
   ...(workerBackend?{selectPublicBrowserBackend:workerBackend.select,openPublicWorker:workerBackend.open}:{}),
   openBinding:openBinding??(async config=>(await import("../browser/playwright_binding.mjs")).openPlaywrightBinding(config))});
}

export async function openPlaywrightRuntime({ownerChannel,...options}){
 await sweepStaleFileSpools();
 const controller=createPlaywrightController({...ownerChannel,resource:options.resource,onDiagnostic:options.onDiagnostic??undefined});
 return openNativeRuntime({...options,controller});
}

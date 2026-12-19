// Trusted composition of the browser allocator. The Universal Browser is the only Web profile. The Native API
// carrier (`native: true`) is the account-bound transport of the product API operations: it opens no Browser UI.
import {openBrowserBinding} from "./browser_binding.mjs";

export async function openPlaywrightBinding({generic=false,native=false,allowRequest,...options}){
 if(generic&&native)throw Error("Trusted Playwright allocator configuration required");
 const carrier=native?await import("./native_api_carrier.mjs"):null;
 return openBrowserBinding({...options,generic,allowRequest:allowRequest??(native?undefined:()=>true),
   native:carrier?carrier.createNativeApiCarrier({}):null});
}

// Native API carrier: the account-bound session proof and the product API adapter. It is not a Web Browser profile.
import {createDpAdapter} from "./dp_adapter.mjs";
import {createDpSessionAuth} from "./dp_session_auth.mjs";
import {createRequestPathLabel,isRequestPathLabel,isRequestRouteShape,routeShape} from "./dp_request_labels.mjs";

export function createNativeApiCarrier(){
 return {createAdapter:createDpAdapter,createSessionAuth:createDpSessionAuth,labelPath:createRequestPathLabel(),
   diagnosticLabels:{validPath:isRequestPathLabel,validShape:isRequestRouteShape,routeShape}};
}

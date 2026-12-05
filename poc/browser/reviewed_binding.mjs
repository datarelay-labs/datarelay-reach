import {createDpAdapter} from "./dp_adapter.mjs";
import {createReviewedEffect} from "./reviewed_effect.mjs";
import {createReviewedUpload} from "./reviewed_upload.mjs";
import {createReviewedDownload,isDownloadMarker,validDownloadBytes} from "./reviewed_download.mjs";
import {createReviewedBrowserScope} from "./reviewed_browser_reads.mjs";
import {createInitializationRecovery} from "./initialization_recovery.mjs";
import {dpBrowserSurfaces} from "./dp_browser_surfaces.mjs";
import {createRequestPathLabel,isRequestPathLabel,isRequestRouteShape,routeShape} from "./dp_request_labels.mjs";
import {projectReviewedObject} from "./reviewed_artifact_scope.mjs";
import {browserReviewPath} from "../mcp/browser_review_channel.mjs";

export function createReviewedBinding({target,pin,initializationRead,reviewedReads}){
 const recovery=createInitializationRecovery({origin:target.origin,reviewedRead:initializationRead,
   approvedDocument:url=>!!dpBrowserSurfaces.reviewedLink(url.href,url.href,target.origin,target.origin)});
 // The native adapter supplies reviewed AI request contracts. The gate also records what it refused during an action.
 const reviewedScope=createReviewedBrowserScope(reviewedReads,target.origin,pin);
 const downloads=createReviewedDownload({contractFor:reviewedScope.downloadContract});
 const uploads=createReviewedUpload({origin:target.origin,contractFor:reviewedScope.uploadContract});
 const effects=createReviewedEffect({origin:target.origin,contractFor:reviewedScope.effectContract});
 const labelPath=createRequestPathLabel();

 return {isDownloadMarker,validateDownload:validDownloadBytes,recovery,reviewedScope,downloads,uploads,effects,labelPath,createAdapter:createDpAdapter,
   reviewPath:browserReviewPath,projectObject:projectReviewedObject,
   diagnosticLabels:{validPath:isRequestPathLabel,validShape:isRequestRouteShape,routeShape}};
}

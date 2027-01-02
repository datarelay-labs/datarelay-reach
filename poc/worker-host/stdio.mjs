import {createReadStream,createWriteStream} from "node:fs";

// Treat inherited descriptors as byte streams even when the runtime cannot
// classify the underlying pipe or socket.
export function workerStdio(){
 return {
   input:createReadStream(null,{fd:0,autoClose:false}),
   output:createWriteStream(null,{fd:1,autoClose:false})
 };
}

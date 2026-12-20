// The process-tree sampler reads /proc synchronously. It runs on its own thread so that a long scan never delays the
// event loop whose delay the benchmark is measuring.
import {parentPort,workerData} from "node:worker_threads";
import {processSample} from "../../browser/bench/equivalent_proc.mjs";

parentPort.on("message", ({id}) => {
  try { parentPort.postMessage({id, row:processSample(workerData.ticksPerSecond)}); }
  catch (error) { parentPort.postMessage({id, error:String(error?.message ?? error)}); }
});

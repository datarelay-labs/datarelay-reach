import {serveViewerDriver} from "../../browser/viewer_socket.mjs";
import {createViewerDriverHost} from "../../browser/viewer_driver.mjs";

const signal = new AbortController();
const host = createViewerDriverHost();
let viewport = {width:640,height:480};
const page = {
  viewportSize: () => viewport,
  setViewportSize: async size => { viewport = size; },
  keyboard: {press: async () => {}},
  screencast: {
    start: async ({onFrame}) => onFrame({data:Buffer.from([0xff,0xd8,0xff,0xd9]), viewportWidth:640, viewportHeight:480}),
    stop: async () => {},
  },
};
const server = await serveViewerDriver({
  path: process.argv[2],
  attachDriver: ({onEnded}) => host.attach({
    onEnded: () => { onEnded(); process.stdout.write("ended\n"); },
    signal: signal.signal, page, returnControl: async () => true, ready: async () => false,
    loadIssue: () => "retry:3",
  }),
});
process.stdout.write("ready\n");
process.stdin.resume();
process.stdin.once("end", async () => { await server.close(); });

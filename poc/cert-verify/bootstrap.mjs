// Electron directory entrypoint. No top-level await before app ready.
import {app} from "electron";
const fixture=process.env.ISOC_CERT_FIXTURE_WORK!==undefined;
const operator=process.env.ISOC_REMOTE_LAUNCH==="1";
if(fixture===operator){console.error("Explicit trusted launch mode required.");app.exit(2);}
else void import(fixture?"./runtime_fixture.mjs":"./operator_gateway.mjs").catch(()=>{
 console.error("Native runtime startup rejected.");app.exit(1);
});

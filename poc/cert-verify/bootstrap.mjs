// Credential-free runtime fixture only. No interactive product launcher.
import {app} from "electron";
if(!process.env.ISOC_CERT_FIXTURE_WORK||process.env.ISOC_REMOTE_LAUNCH==="1"){
 console.error("Explicit credential-free fixture required.");app.exit(2);
}else void import("./runtime_fixture.mjs").catch(()=>{
 console.error("Native runtime fixture startup rejected.");app.exit(1);
});

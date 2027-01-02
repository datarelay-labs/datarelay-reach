// Opens one page in the browser that is shipped, with its sandbox, the way the workers do. It reaches no network.
import {createRequire} from "node:module";
import {join} from "node:path";
const {chromium}=createRequire(join(process.argv[2],"package.json"))("playwright");
const browser=await chromium.launch({headless:true,chromiumSandbox:true,timeout:30000});
try{
 const page=await browser.newPage();
 await page.setContent("<title>Reach</title><p>ready</p>");
 if(await page.title()!=="Reach"||!(await page.screenshot()).length)throw Error("the page was not drawn");
}finally{await browser.close();}
console.log("ready");

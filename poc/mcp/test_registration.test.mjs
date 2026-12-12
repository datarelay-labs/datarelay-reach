import {test} from "node:test";
import assert from "node:assert/strict";
import {readFileSync,readdirSync,statSync} from "node:fs";
import {join,basename,dirname} from "node:path";
import {fileURLToPath} from "node:url";

// Every node test file under poc/ must be named by a package.json script or a
// CI scenario in .engineering/tests.yaml, so a new test cannot silently stay
// outside the default `npm test` and the CI gate.
const root=join(dirname(fileURLToPath(import.meta.url)),"..","..");
function walk(dir,out=[]){
 for(const name of readdirSync(dir)){
  if(name==="node_modules"||name==="target"||name.startsWith("."))continue;
  const path=join(dir,name),stat=statSync(path);
  if(stat.isDirectory())walk(path,out);
  else if(/\.test\.mjs$/u.test(name))out.push(path);
 }
 return out;
}
function registered(){
 const sources=[readFileSync(join(root,".engineering","tests.yaml"),"utf8")];
 for(const dir of readdirSync(join(root,"poc"),{withFileTypes:true}))
  if(dir.isDirectory()){try{sources.push(readFileSync(join(root,"poc",dir.name,"package.json"),"utf8"));}catch{}}
 const names=new Set();
 for(const source of sources)for(const token of source.split(/[\s"'`]+/u))if(/\.test\.mjs$/u.test(token))names.add(basename(token));
 return names;
}
test("every poc test file is registered in npm test or a CI scenario",()=>{
 const names=registered();
 const missing=walk(join(root,"poc")).filter(file=>!names.has(basename(file))).map(file=>file.slice(root.length+1));
 assert.deepEqual(missing,[]);
});
test("the redirect, client-metadata and OAuth gateway tests run in the default mcp test script",()=>{
 const script=JSON.parse(readFileSync(join(root,"poc","mcp","package.json"),"utf8")).scripts.test.split(/\s+/u);
 for(const name of ["redirect_policy.test.mjs","redirect_policy_defaults.test.mjs","client_metadata.test.mjs","client_metadata_gateway.test.mjs","browser_consent.test.mjs","test_registration.test.mjs"])
  assert.ok(script.includes(name),name);
});

test("browser policy fixture selection includes UB02 and the D09 generic service profile",()=>{
 const scripts=JSON.parse(readFileSync(join(root,"poc/browser/package.json"),"utf8")).scripts;
 const pattern=new RegExp(scripts["test:fixture:policy"].match(/--test-name-pattern='([^']+)'/u)[1],"u");
 for(const name of [
   "UB02 universal browser dispatches an unseen control and shows the native denial",
   "D09 a target that denies a control is shown its own denial after hand-back, the Browser still dispatches it",
   "D09 ten simultaneous generic bindings refuse an eleventh and recover one slot",
   "C06 two members never see each other's artifacts or sessions, and a wedged renderer disposes only its own binding"
 ])assert.match(name,pattern);
});

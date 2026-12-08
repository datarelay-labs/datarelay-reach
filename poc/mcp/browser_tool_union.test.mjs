import test from "node:test";
import assert from "node:assert/strict";
import {AjvJsonSchemaValidator} from "@modelcontextprotocol/sdk/validation/ajv";
import {browserTools,routedBrowserTool,unionBrowserTool} from "./browser_tools.mjs";
import {browserTools as reviewedTools} from "./dp_browser_tools.mjs";

// A client connected to a registered DP site and the public context sees ONE tool list. Both the reviewed DP tools and
// the universal tools use the same names, so the listed schema has to describe the calls either route accepts.
const routed=tool=>{const {operation,...rest}=tool;return routedBrowserTool(rest,true,true);};
const universal=new Map(browserTools.map(tool=>[tool.name,routed(tool)]));
const reviewed=new Map(reviewedTools.map(tool=>[tool.name,routed(tool)]));
const union=name=>unionBrowserTool(universal.get(name),reviewed.get(name));
const validator=tool=>new AjvJsonSchemaValidator().getValidator(tool.inputSchema);
const kinds=tool=>{
  const found=new Set(),walk=node=>{
    if(!node||typeof node!=="object")return;
    if(Array.isArray(node)){node.forEach(walk);return;}
    const kind=node.properties?.kind;
    if(kind?.enum)kind.enum.forEach(value=>found.add(value));
    Object.values(node).forEach(walk);
  };
  walk(tool.inputSchema);return found;
};
const id="00000000-0000-4000-8000-000000000001";

test("PC3 a tool whose schema differs between the DP and universal sets lists both call shapes", () => {
  const shared=[...universal.keys()].filter(name=>reviewed.has(name)&&
    JSON.stringify(universal.get(name).inputSchema)!==JSON.stringify(reviewed.get(name).inputSchema));
  assert.deepEqual(shared.sort(),["browser_act_ref","browser_batch","browser_capture","browser_navigate","browser_observe","browser_ready"]);
  for(const name of shared){
    const tool=union(name);
    assert.equal(tool.inputSchema.type,"object",name);
    assert.ok(tool.inputSchema.anyOf?.length===2,name);
    assert.ok(tool.inputSchema.properties.site_id,name);
    assert.ok(tool.inputSchema.properties.page_id,name);
  }
});

test("PC3 browser_observe accepts every universal view and the reviewed views", () => {
  const validate=validator(union("browser_observe"));
  for(const input of [{view:"overview"},{view:"compact"},{view:"interactive"},{view:"content",revision:id,offset:0},{view:"rows",table:0},
    {view:"region",ref:id,revision:id},{view:"compact",site_id:"registered"},
    {view:"content",links:true},{view:"content",offset:0,revision:id,links:false}])
    assert.equal(validate(input).valid,true,JSON.stringify(input));
  for(const input of [{},{view:"bogus"},{view:"overview",since:id},{view:"rows",links:true},{view:"content",links:"yes"},
    {view:"region",ref:id,revision:id,links:false}])
    assert.equal(validate(input).valid,false,JSON.stringify(input));
});

test("PC3 browser_act_ref lists the kinds of both sets", () => {
  const listed=kinds(union("browser_act_ref"));
  for(const kind of [...kinds(universal.get("browser_act_ref")),...kinds(reviewed.get("browser_act_ref"))])
    assert.ok(listed.has(kind),kind);
  for(const kind of ["drag","dblclick","contextclick","slide","type","request_effect","execute_effect","request_upload"])
    assert.ok(listed.has(kind),kind);
});

test("PC3 descriptions keep the universal text first and name the DP behavior", () => {
  const tool=union("browser_preview");
  assert.ok(tool.description.startsWith(universal.get("browser_preview").description));
  assert.match(tool.description,/registered DP site/);
  assert.match(tool.description,/approved DP viewport/);
});

test("PC3 tools with equal schemas keep the same schema and tools present in one set are untouched", () => {
  assert.deepEqual(union("browser_scroll").inputSchema,universal.get("browser_scroll").inputSchema);
  assert.ok(universal.has("browser_act_point")&&!reviewed.has("browser_act_point"));
  assert.ok(reviewed.has("browser_click")&&!universal.has("browser_click"));
  const same=universal.get("browser_scroll");
  assert.deepEqual(unionBrowserTool(same,same),same);
});

test("PC3 tools/list of a DP reviewed primary plus the public context keeps the universal schemas", async t => {
  const {createBrowserMcpServer}=await import("./browser_mcp_server.mjs");
  const {createBrowserWorkspace}=await import("./browser_workspace.mjs");
  const {Client}=await import("@modelcontextprotocol/sdk/client/index.js");
  const {InMemoryTransport}=await import("@modelcontextprotocol/sdk/inMemory.js");
  const registry={list:()=>[],select:()=>({status:"SITE_UNAVAILABLE"}),changing:()=>false};
  const workspace=createBrowserWorkspace({owner:"c",member:"m",resource:"https://service.test/mcp",registry,
    preparePublic:async()=>{throw Error("not used");}});
  const ui=Object.fromEntries(reviewedTools.map(tool=>[tool.operation,()=>({status:"OK"})]));
  const adapter={tools:[{name:"auth_status",description:"status",inputSchema:{type:"object",properties:{},additionalProperties:false}}],
    reviewedBrowserTools:reviewedTools,createReadGateway:()=>({close(){},state:()=>"ACTIVE",invoke:()=>({status:"OK"}),recordLifecycle(){}}),
    ids:[],executableCatalog:[]};
  const listed=[];
  const {server}=createBrowserMcpServer({},{workspace,policyProfile:"reviewed",browserUi:ui,initiallyAuthenticated:true,
    onToolsListed:event=>listed.push(event)},adapter);
  const client=new Client({name:"pc3",version:"1"});
  const [ct,st]=InMemoryTransport.createLinkedPair();
  await server.connect(st);await client.connect(ct);
  t.after(async()=>{await client.close();await server.close();await workspace.close();});
  const {tools}=await client.listTools();
  const byName=new Map(tools.map(tool=>[tool.name,tool]));
  assert.ok(byName.has("browser_act_point"),"universal-only tools are listed");
  assert.ok(byName.has("browser_click"),"reviewed-only tools stay listed");
  for(const name of ["logout","artifact_fetch","artifact_view"])assert.ok(byName.has(name),name);
  const navigate=validator(byName.get("browser_navigate"));
  for(const input of [{url:"http://public.test/"},{site_id:"reviewed",surface:"case_detail",id:"case-1"}])
    assert.equal(navigate(input).valid,true,JSON.stringify(input));
  const validate=new AjvJsonSchemaValidator().getValidator(byName.get("browser_observe").inputSchema);
  for(const view of ["overview","compact","interactive"])assert.equal(validate({view}).valid,true,view);
  assert.ok(kinds(byName.get("browser_act_ref")).has("drag"));
  assert.ok(kinds(byName.get("browser_act_ref")).has("request_effect"));
  // The served list is recorded as names plus short digests so a real client session can be compared with this one.
  assert.equal(listed.length,1);
  assert.match(listed[0].digest,/^[a-f0-9]{16}$/);
  assert.equal(listed[0].tools.length,tools.length);
  assert.ok(listed[0].tools.every(tool=>/^[a-z][a-z_]*$/.test(tool.name)&&/^[a-f0-9]{10}$/.test(tool.digest)));
  assert.ok(!JSON.stringify(listed).includes("Observe"));
});

test("the served tool text and schemas carry none of the retired masking wording and offer every pointer action", () => {
  // A client that caches an older tool snapshot shows these retired phrases; the current server must never serve them.
  const retired=[/masked/iu,/Form values are hidden/iu];
  for(const [label,set] of [["universal",universal],["reviewed",reviewed],["union",new Map([...universal.keys()].map(name=>[name,reviewed.has(name)?union(name):universal.get(name)]))]]){
    const text=JSON.stringify([...set.values()]);
    for(const pattern of retired)assert.ok(!pattern.test(text),label+" "+pattern);
  }
  const act=kinds(universal.get("browser_act_ref"));
  for(const kind of ["click","dblclick","contextclick","drag","slide","type","press"])assert.ok(act.has(kind),"universal "+kind);
  assert.ok(!kinds(reviewed.get("browser_act_ref")).has("dblclick"),"the reviewed set stays without pointer variants");
});

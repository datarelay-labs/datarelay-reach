import net from "node:net";

// A test site of the public context. The context never reaches a private address, whatever the operator allows for registered
// sites, so the test site has public ones; only in the process of the test do connections to them end on this host.
export const publicAddress="8.8.4.4",publicAddress6="2001:4860:4860::8844";
const here=new Map([[publicAddress,"127.0.0.1"],[publicAddress6,"::1"]]);
let users=0,connect;

/** Until the returned function is called, connections to the two addresses go to the loopback of the same family. */
export function landPublicFixture(){
 if(users++===0){
  connect=net.createConnection;
  const original=connect;
  const land=address=>here.get(address)??address;
  // A name with several admitted addresses is dialled through its fixed list of them.
  const landed=lookup=>(name,options,done)=>lookup(name,options,(error,found,...rest)=>
    done(error,Array.isArray(found)?found.map(entry=>({...entry,address:land(entry.address)})):land(found),...rest));
  net.createConnection=(options,...rest)=>original(options&&typeof options==="object"?{...options,
    ...(here.has(options.host)?{host:land(options.host)}:{}),...(options.lookup?{lookup:landed(options.lookup)}:{})}:options,...rest);
 }
 let used=true;
 return ()=>{if(used){used=false;if(--users===0)net.createConnection=connect;}};
}

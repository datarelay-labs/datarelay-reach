// Test-only CA in a disposable Chromium user trust database.
import {execFileSync} from "node:child_process";
import {createHash,X509Certificate} from "node:crypto";
import {mkdirSync,mkdtempSync,readFileSync,rmSync,writeFileSync} from "node:fs";
import {tmpdir} from "node:os";
import {join} from "node:path";

export function fixtureBrowserCa(t){
 const home=mkdtempSync(join(tmpdir(),"isoc-fixture-ca-"));
 const previous=process.env.HOME;
 t.after(()=>{
   if(previous===undefined)delete process.env.HOME;
   else process.env.HOME=previous;
   rmSync(home,{recursive:true,force:true});
 });
 const root=join(home,"root.pem"),rootKey=join(home,"root.key");
 const db=join(home,".pki","nssdb");
 const run=(tool,args)=>execFileSync(tool,args,{stdio:["ignore","pipe","pipe"],timeout:10000});
 run("openssl",["req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=ISOC fixture CA",
   "-addext","basicConstraints=critical,CA:TRUE","-addext","keyUsage=critical,keyCertSign",
   "-keyout",rootKey,"-out",root]);
 mkdirSync(db,{recursive:true});
 run("certutil",["-N","--empty-password","-d","sql:"+db]);
 run("certutil",["-A","-n","ISOC fixture CA","-t","C,,","-i",root,"-d","sql:"+db]);
 return {
   home,
   issue(ip,dnsNames=[]){
     const key=join(home,ip+".key"),csr=join(home,ip+".csr"),cert=join(home,ip+".pem"),ext=join(home,ip+".ext");
     writeFileSync(ext,"basicConstraints=critical,CA:FALSE\nsubjectAltName=IP:"+ip+dnsNames.map(name=>",DNS:"+name).join("")+"\nextendedKeyUsage=serverAuth\n");
     run("openssl",["req","-new","-newkey","rsa:2048","-nodes","-subj","/CN="+ip,"-keyout",key,"-out",csr]);
     run("openssl",["x509","-req","-in",csr,"-CA",root,"-CAkey",rootKey,"-CAcreateserial","-days","1","-extfile",ext,"-out",cert]);
     const certificate=readFileSync(cert);
     const publicKey=new X509Certificate(certificate).publicKey.export({type:"spki",format:"der"});
     return {key:readFileSync(key),cert:certificate,pin:createHash("sha256").update(publicKey).digest("base64")};
   }
 };
}

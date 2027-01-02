import {createServer} from "node:http";
import {once} from "node:events";
import {denseObservationHtml} from "../observe_fixture_page.mjs";
import {grid} from "../grid_fixture_page.mjs";

export const cases=["dense","grid","grid-pinned"];
export const action={role:"button",name:"Apply fixture change"};
export const initial={role:"heading",name:"Fixture pending"};
export const witness={role:"heading",name:"Fixture applied"};

export async function startFixtures(){
  const pages=[denseObservationHtml({below:10}),grid({rows:5}),grid({rows:3,pinnedLeft:true})];
  const segment=`<section style="position:absolute;top:0;left:0;z-index:2;background:white;display:flex;align-items:center">
    <h1 style="font-size:16px;margin:0">${initial.name}</h1>
    <button type="button">${action.name}</button>
    <script>
      document.currentScript.previousElementSibling.onclick=event=>{
        event.currentTarget.previousElementSibling.textContent=${JSON.stringify(witness.name)};
      };
    </script>
  </section>`;
  const bodies=new Map(cases.map((name,index)=>["/"+name,pages[index].replace(/<\/body>|$/u,segment+"$&")]));
  const server=createServer((req,res)=>{
    const body=bodies.get(req.url);
    res.writeHead(body?200:404,{"Content-Type":"text/html; charset=utf-8","Cache-Control":"no-store"});
    res.end(body);
  });
  server.listen(0,"127.0.0.1");
  await once(server,"listening");
  return {origin:"http://127.0.0.1:"+server.address().port,
    close:()=>new Promise((resolve,reject)=>server.close(error=>error?reject(error):resolve()))};
}

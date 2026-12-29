const region=document.getElementById("pending-logins");
let last;
async function poll(){
 try{
  const response=await fetch("/native-login/member/pending",{cache:"no-store"});
  if(response.status===401||response.status===403)return;
  if(response.ok){
   const html=await response.text();
   if(html!==last){region.innerHTML=html;last=html;}
  }
 }catch{}
 setTimeout(poll,3000);
}
setTimeout(poll,3000);
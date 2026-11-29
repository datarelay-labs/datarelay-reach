// Trusted operator identity binding around a dedicated native browser adapter.
// No identity fingerprint, user data or credentials are returned to MCP.
export function bindNativeIdentity(proof,expected){
 if(typeof proof?.identityBinding!=="function"||typeof proof?.status!=="function"||
    typeof expected!=="string"||!expected)throw Error("Trusted account required");
 let binding=null,invalid=false;
 async function verify(){
   if(invalid)return {authenticated:false,binding_invalid:true};
   const v=await proof.identityBinding(expected,binding);
   if(v?.authenticated===false){
     if(binding)invalid=true;
     return {authenticated:false,...(invalid?{binding_invalid:true}:{})};
   }
   if(v?.authenticated!==true||v.identity_match!==true||v.current_user_read!==true){
     if(v?.identity_match===false||binding)invalid=true;
     return {authenticated:false,...(invalid?{binding_invalid:true}:{})};
   }
   if(!binding){
     if(typeof v.binding!=="string"||!/^[a-f0-9]{64}$/.test(v.binding)){invalid=true;return {authenticated:false,binding_invalid:true};}
     binding=v.binding;
   }
   return {authenticated:true,current_user_read:true};
 }
 return Object.freeze({
   status:async()=>{
     if(invalid)return {authenticated:false,binding_invalid:true};
     const v=await proof.status();
     if(v?.authenticated===false){if(binding)invalid=true;return {authenticated:false,...(invalid?{binding_invalid:true}:{})};}
     if(v?.authenticated!==true)throw Error("Unrecognized native status");
     return await verify();
   },
   compareVisibleIdentifier:()=>verify()
 });
}

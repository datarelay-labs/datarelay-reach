import {readDeploymentConfig,deploymentPreflight,playwrightDeploymentPreflight} from "./deployment_config.mjs";
try{
 const args=process.argv.slice(2);
 const playwright=args[0]==="--playwright";
 if(args.length!==(playwright?2:1))throw Error("INVALID_ARGUMENTS");
 const result=await (playwright?playwrightDeploymentPreflight:deploymentPreflight)(
   await readDeploymentConfig(args[playwright?1:0]));
 console.log(JSON.stringify(result));
 process.exitCode=result.prerequisites_ready?0:1;
}catch(error){
 console.log(JSON.stringify({error:"INVALID_DEPLOYMENT_CONFIG",...(error?.configKey?{key:error.configKey}:{})}));
 process.exitCode=2;
}

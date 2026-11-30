import {readDeploymentConfig,deploymentPreflight} from "./deployment_config.mjs";
try{
 if(process.argv.length!==3)throw Error("INVALID_ARGUMENTS");
 const result=await deploymentPreflight(await readDeploymentConfig(process.argv[2]));
 console.log(JSON.stringify(result));
 process.exitCode=result.prerequisites_ready?0:1;
}catch{
 console.log(JSON.stringify({error:"INVALID_DEPLOYMENT_CONFIG"}));
 process.exitCode=2;
}

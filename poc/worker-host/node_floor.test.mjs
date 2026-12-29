import {test} from "node:test";
import assert from "node:assert/strict";
import {nodeProblem} from "./node_floor.mjs";

test("a Node.js without the security fixes, of an unknown line or that is no release is named and refused",()=>{
 for(const good of ["24.24.0","v24.24.1","24.30.0","22.24.0","26.15.1","v26.16.0",process.version])assert.equal(nodeProblem(good),null,good);
 for(const old of ["24.23.9","v24.21.0","22.23.0","26.15.0","26.0.0"])assert.match(nodeProblem(old),/lacks security fixes/u,old);
 for(const line of ["18.20.8","20.19.0","23.11.0","25.9.0","27.0.0"])assert.match(nodeProblem(line),/does not support/u,line);
 for(const odd of ["","24.24","24.24.0-nightly","v26.16.0-rc.1","latest"])assert.match(nodeProblem(odd),/not a release/u,odd);
});

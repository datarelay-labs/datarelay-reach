import {readFileSync} from "node:fs";

const {comment:_,...floors}=JSON.parse(readFileSync(new URL("./node_floor.json",import.meta.url)));

/** Why this Node.js is not used, in a sentence for the operator, or null when it is a supported and patched one. */
export function nodeProblem(version){
 const parts=/^v?(\d+)\.(\d+)\.(\d+)$/u.exec(version)?.slice(1).map(Number);
 const supported=Object.values(floors).join(", ");
 if(!parts)return `Node.js ${version} is not a release. Reach needs one of these or a later one of the same line: ${supported}.`;
 const floor=floors[parts[0]]?.split(".").map(Number);
 if(!floor)return `Node.js ${version} is of a line Reach does not support. It needs one of these or a later one of the same line: ${supported}.`;
 const older=parts[1]<floor[1]||parts[1]===floor[1]&&parts[2]<floor[2];
 return older?`Node.js ${version} lacks security fixes. Reach needs ${floors[parts[0]]} or later of this line.`:null;
}

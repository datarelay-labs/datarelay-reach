import {writeFile} from "node:fs/promises";
import {buildSnapshot, snapshotPath} from "./snapshot.mjs";

await writeFile(snapshotPath, JSON.stringify(await buildSnapshot(), null, 2) + "\n");

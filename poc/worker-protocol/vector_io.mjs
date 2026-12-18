import {readdirSync, readFileSync, statSync} from "node:fs";
import {join} from "node:path";
import {fileURLToPath} from "node:url";

export function vectorFiles(inputs = []) {
  const paths = inputs.length ? inputs : [fileURLToPath(new URL("./vectors/", import.meta.url))];
  return paths.flatMap(path => statSync(path).isDirectory()
    ? readdirSync(path).filter(name => name.endsWith(".json")).sort().map(name => join(path, name))
    : [path]);
}

export function loadVectors(inputs = []) {
  return vectorFiles(inputs).flatMap(file => JSON.parse(readFileSync(file, "utf8")));
}

export function vectorHeader(header) {
  const {id, generation, deadline} = header;
  return {...header, id: BigInt(id), generation: BigInt(generation), deadline: BigInt(deadline)};
}

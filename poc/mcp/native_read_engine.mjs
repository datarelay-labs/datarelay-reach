import Ajv from "ajv";
import {composeReadEngines} from "../native-api/read_engines.mjs";
export const {createQueryReadEngine,createAthReadEngine}=composeReadEngines(Ajv);

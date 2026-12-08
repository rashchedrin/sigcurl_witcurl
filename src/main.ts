// Whether a module is the program node was started with. import.meta.main
// does this from Node 24 on; distributions ship older Node.

import * as fs from "node:fs";
import * as url from "node:url";

export function isMain(moduleUrl: string): boolean {
  const entry = process.argv[1];
  if (!entry) return false;
  try {
    return fs.realpathSync(entry) === fs.realpathSync(url.fileURLToPath(moduleUrl));
  } catch {
    return false;
  }
}

import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

/** A static site: everything runs in the browser, keys never leave it. The SDK is the repo itself (../..). */
export default {
  output: "export",
  images: { unoptimized: true },
  turbopack: { root: resolve(dirname(fileURLToPath(import.meta.url)), "../..") },
};

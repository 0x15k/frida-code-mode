/** Smoke-test entry for targets without a language bridge. */

import { runHooks } from "../src/runtime.js";
import { nativeOpenHook } from "../src/hooks/native-open.js";

runHooks([nativeOpenHook]);

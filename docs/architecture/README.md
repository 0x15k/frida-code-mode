# Runtime architecture

[Open the interactive Archify diagram](runtime.html). The [editable model](runtime.architecture.json) links its components to source at revision `77c2368`. Download the HTML and open it in a browser to explore the diagram.

## Request path

1. [McpController](../../frida_code_mode/mcp.py#L250) receives TypeScript or an entry file. [HookCompiler](../../frida_code_mode/compiler.py#L91) builds one JavaScript bundle on the host.
2. The controller selects [USB, remote TCP or SSH](../../frida_code_mode/transport/__init__.py#L25). [CodeModeSession](../../frida_code_mode/session.py#L119) spawns or attaches to the target and [loads the script](../../frida_code_mode/session.py#L245) into its process.
3. [runHooks](../../agent/src/runtime.ts#L189) installs the bundle's hooks in the target process. Deferred hooks use `Java.perform()`, the ObjC main queue, or the direct path. A Swift hook can import `frida-swift-bridge` directly and check `Swift.available` in the target process.
4. Frida messages reach [the event parser](../../frida_code_mode/events.py#L66), and MCP can return them from the initial call or through `drain_session`. The session [retains the previous source and configuration](../../frida_code_mode/session.py#L305) so a failed replacement can be rolled back.

`agent_ready` is emitted after the runtime invokes the installers. An asynchronous installer can settle later.

## Graphify source map

A code-only Graphify scan of the tracked tree at `77c2368` found 674 nodes and 1,823 edges. `CodeModeSession`, `HookEvent`, `McpController` and `HookCompiler` were its most connected nodes. Those degrees include test references. The runtime path above follows the actual call sites.

To reproduce the scan without local configuration or build artifacts, run this from the repository:

```sh
scan_dir="$(mktemp -d)"
git archive 77c2368 | tar -x -C "$scan_dir"
graphify extract "$scan_dir" --code-only
graphify explain CodeModeSession --graph "$scan_dir/graphify-out/graph.json"
```

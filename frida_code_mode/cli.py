"""`frida-code-mode` command-line interface.

    devices                         list adb devices and their frida-server status
    server [--serial S] [--force]   ensure a matching frida-server is running
    init [DIR]                      scaffold a Frida 17 TypeScript hook workspace
    compile ENTRY -o OUT            compile a TS/JS hook entry into a Frida agent
    run ENTRY --package P ...        compile (if needed), run on device, stream events
    exec -c CODE --package P ...    compile inline TypeScript and run (Code Mode)
    repl ENTRY --package P ...       edit -> recompile -> hot-reload loop

Events are printed as NDJSON (one JSON object per line) so the output pipes
cleanly into another tool. No target is ever defaulted: --package is required
for run/exec/repl.
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import sys
from pathlib import Path
from typing import TYPE_CHECKING

from .compiler import HookCompiler
from .config import (
    Platform,
    RunConfig,
    TargetConfig,
    TransportConfig,
    TransportKind,
)
from .errors import FridaCodeModeError, FridaServerError
from .events import HookEvent
from .ios import check_ios_server, ensure_ios_server
from .ios.server import _prepare_ios_run
from .workspace import ensure_managed_workspace, prepare_inline_source, scaffold_workspace

if TYPE_CHECKING:
    from .runner import RunResult


def _event_to_dict(event: HookEvent) -> dict:
    result = {
        "kind": event.kind.value,
        "hook": event.hook,
        "source": event.source,
        "seq": event.seq,
        "agent_ts": event.agent_ts,
        "host_ts": event.host_ts,
        "data": event.data,
    }
    if event.generation is not None:
        result["generation"] = event.generation
    return result


def _print_event(event: HookEvent) -> None:
    sys.stdout.write(json.dumps(_event_to_dict(event), default=str) + "\n")
    sys.stdout.flush()


def _default_project_dir() -> Path:
    # Prefer the repo's ./agent when running from a source checkout; otherwise
    # provision the cached managed workspace so wheel/uvx installs work standalone.
    repo_agent = Path(__file__).resolve().parent.parent / "agent"
    if (repo_agent / "package.json").exists():
        return repo_agent
    return ensure_managed_workspace(repo_agent_dir=None)


def _project_dir(project: str | None) -> Path:
    return Path(project).expanduser().resolve() if project else _default_project_dir()


def _transport_from_args(args: argparse.Namespace) -> TransportConfig:
    return TransportConfig(
        kind=TransportKind(args.transport),
        serial=getattr(args, "serial", None),
        host=getattr(args, "host", "127.0.0.1"),
        remote_port=getattr(args, "remote_port", 27042),
        local_port=getattr(args, "local_port", 27042),
        ssh_user=getattr(args, "ssh_user", "mobile"),
        ssh_port=getattr(args, "ssh_port", 22),
    )


def _cmd_devices(args: argparse.Namespace) -> int:
    from .android import AdbClient, FridaServerManager, list_devices

    devices = list_devices()
    if not devices:
        print("No adb devices found.")
        return 0
    for d in devices:
        line = f"{d.serial}\t{d.state}"
        if d.state == "device":
            try:
                status = FridaServerManager(AdbClient(d.serial)).status()
                line += f"\tfrida-server={'running' if status.running else ('installed' if status.installed else 'absent')}"
                if status.version:
                    line += f" ({status.version})"
            except FridaCodeModeError as exc:
                line += f"\tfrida-server=?({exc})"
        print(line)
    return 0


def _cmd_server(args: argparse.Namespace) -> int:
    if args.platform == Platform.IOS:
        if not args.host:
            raise FridaServerError("server --platform ios requires --host")
        transport = _transport_from_args(args)
        if args.install:
            report = ensure_ios_server(transport, version=args.version, install=True, force=args.force)
        else:
            report = check_ios_server(transport, version=args.version)
        print(json.dumps(dataclasses.asdict(report)))
        return 0 if report.healthy else 1

    from .android import AdbClient, FridaServerManager

    manager = FridaServerManager(AdbClient(args.serial))
    status = manager.ensure(version=args.version, force=args.force)
    print(f"frida-server ready: version={status.version} running={status.running}")
    return 0


def _cmd_compile(args: argparse.Namespace) -> int:
    project = _project_dir(args.project)
    compiled = HookCompiler(project).compile(
        args.entry, args.output, typecheck=not args.no_typecheck
    )
    print(
        json.dumps(
            {
                "path": str(compiled.path),
                "sha256": compiled.sha256,
                "size_bytes": compiled.size_bytes,
            }
        )
    )
    return 0


def _build_run_config(args: argparse.Namespace) -> RunConfig:
    target = TargetConfig(
        platform=Platform(args.platform),
        package=args.package,
        spawn=not args.attach,
        activity=args.activity,
    )
    agent_config = json.loads(args.agent_config) if args.agent_config else {}
    return RunConfig(
        target=target,
        transport=_transport_from_args(args),
        duration=args.duration,
        hooks=tuple(args.hook or ()),
        agent_config=agent_config,
        ensure_server=not args.no_server,
        frida_version=args.frida_version,
        provision_ios=args.provision_ios,
        verify_ios=args.verify_ios,
    )


def _resolve_agent(args: argparse.Namespace, project: Path) -> Path:
    """Compile the entry if it is a source file; otherwise treat it as a
    pre-compiled agent path."""
    entry = Path(args.entry)
    if entry.suffix in {".ts"} or args.force_compile:
        out = Path(args.output) if args.output else project / "build" / f"{entry.stem}.js"
        compiled = HookCompiler(project).compile(
            args.entry, out, typecheck=not args.no_typecheck
        )
        return compiled.path
    if entry.is_absolute() or entry.exists():
        return entry
    project_entry = project / entry
    return project_entry if project_entry.exists() else entry


def _cmd_init(args: argparse.Namespace) -> int:
    target = scaffold_workspace(
        args.directory, install_deps=args.install, overwrite=args.force
    )
    print(
        json.dumps(
            {
                "workspace": str(target),
                "installed_deps": bool(args.install),
            }
        )
    )
    return 0


def _cmd_exec(args: argparse.Namespace) -> int:
    from .runner import CodeModeRunner

    code = Path(args.code_file).read_text(encoding="utf-8") if args.code_file else args.code
    project = _project_dir(args.project) if args.project else ensure_managed_workspace()
    entry = prepare_inline_source(code, project, hook_id=args.hook_id, platform=args.platform)
    out = Path(args.output) if args.output else project / "build" / f"{entry.stem}.js"
    compiled = HookCompiler(project).compile(entry, out, typecheck=not args.no_typecheck)
    config = _build_run_config(args)
    runner = CodeModeRunner(agent_project_dir=project)
    return _report_run(runner.run(config, compiled))


def _report_run(result: RunResult) -> int:
    for event in result.events:
        _print_event(event)
    errors = result.error_count
    summary = {
        "summary": True,
        "package": result.package,
        "agent_sha256": result.agent_sha256,
        "events": len(result.events),
        "hits": len(result.hits()),
        "errors": errors,
        "stats": dataclasses.asdict(result.stats) if result.stats else None,
    }
    sys.stderr.write(json.dumps(summary) + "\n")
    return 1 if errors else 0


def _cmd_run(args: argparse.Namespace) -> int:
    from .runner import CodeModeRunner

    project = _project_dir(args.project)
    agent_path = _resolve_agent(args, project)
    config = _build_run_config(args)
    runner = CodeModeRunner(agent_project_dir=project)
    return _report_run(runner.run(config, agent_path))


def _cmd_repl(args: argparse.Namespace) -> int:
    from .repl import WatchRepl
    from .session import CodeModeSession
    from .transport import build_transport

    project = _project_dir(args.project)
    compiler = HookCompiler(project)
    entry = compiler.resolve_entry(args.entry, must_exist=False)
    config = _build_run_config(args)
    _prepare_ios_run(config)
    transport = build_transport(config.transport)
    transport.start()
    try:
        device = transport.device
        session = CodeModeSession(device, config.target, reacquire=getattr(transport, "reacquire", None))
        session.open()
        try:
            out = Path(args.output) if args.output else project / "build" / "repl-agent.js"
            repl = WatchRepl(
                compiler,
                session,
                entry=str(entry),
                output=str(out),
                watch_paths=[project / "src", entry.parent],
                on_event=_print_event,
                on_reload=lambda label, err: sys.stderr.write(
                    json.dumps({"reload": label, "error": err}) + "\n"
                ),
                select_hooks=config.hooks,
                agent_config=config.agent_config or None,
            )
            return 0 if repl.run(max_seconds=args.max_seconds) else 1
        finally:
            session.close()
    finally:
        transport.stop()


def _add_ssh_options(
    p: argparse.ArgumentParser, *, host: str | None = "127.0.0.1"
) -> None:
    p.add_argument("--host", default=host, help="Remote/SSH host")
    p.add_argument("--remote-port", type=int, default=27042)
    p.add_argument("--local-port", type=int, default=27042)
    p.add_argument("--ssh-user", default="mobile")
    p.add_argument("--ssh-port", type=int, default=22)


def _add_run_options(p: argparse.ArgumentParser) -> None:
    p.add_argument("--platform", choices=[x.value for x in Platform], default=Platform.ANDROID.value)
    p.add_argument("--package", required=True, help="Target package name / bundle id")
    p.add_argument("--attach", action="store_true", help="Attach to a running process (no spawn)")
    p.add_argument("--activity", default=None, help="Android: explicit launch activity")
    p.add_argument("--duration", type=float, default=5.0, help="Observation window (seconds)")
    p.add_argument("--hook", action="append", help="Run only this hook id (repeatable)")
    p.add_argument("--agent-config", default=None, help="JSON object posted to the agent at load")
    p.add_argument("--transport", choices=[x.value for x in TransportKind], default=TransportKind.USB.value)
    p.add_argument("--serial", default=None, help="Device serial (USB)")
    _add_ssh_options(p)
    server = p.add_mutually_exclusive_group()
    server.add_argument("--no-server", action="store_true", help="Skip frida-server provisioning")
    server.add_argument("--verify-ios", action="store_true", help="Verify iOS frida-server over SSH")
    server.add_argument("--provision-ios", action="store_true", help="Provision iOS over root SSH")
    p.add_argument("--frida-version", default=None, help="Pin frida-server version")
    p.add_argument("--project", default=None, help="Agent project dir (default: ./agent)")
    p.add_argument("--output", default=None, help="Compiled agent output path")
    p.add_argument(
        "--no-typecheck", action="store_true",
        help="Legacy flag to disable bundle compression. frida-compile still checks types.",
    )
    p.add_argument("--force-compile", action="store_true", help="Compile even a .js entry")


def _add_target_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("entry", help="Hook source entry (.ts) or a pre-compiled agent (.js)")
    _add_run_options(p)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="frida-code-mode")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("devices", help="List adb devices and frida-server status").set_defaults(
        func=_cmd_devices
    )

    server = sub.add_parser("server", help="Ensure frida-server on Android or verify it on iOS")
    server.add_argument("--serial", default=None)
    server.add_argument("--version", default=None)
    server.add_argument("--force", action="store_true", help="Replace a running server (iOS requires --install)")
    server.add_argument("--install", action="store_true", help="Provision iOS frida-server over root SSH")
    server.add_argument("--platform", choices=[x.value for x in Platform], default=Platform.ANDROID.value)
    _add_ssh_options(server, host=None)
    server.set_defaults(func=_cmd_server, transport=TransportKind.SSH.value)

    init_p = sub.add_parser("init", help="Scaffold a Frida 17 TypeScript hook workspace")
    init_p.add_argument("directory", nargs="?", default="frida-agent")
    init_p.add_argument("--install", action="store_true", help="Run npm install in workspace")
    init_p.add_argument("--force", action="store_true", help="Overwrite existing template files")
    init_p.set_defaults(func=_cmd_init)

    compile_p = sub.add_parser("compile", help="Compile a hook entry into a Frida agent")
    compile_p.add_argument("entry")
    compile_p.add_argument("-o", "--output", required=True)
    compile_p.add_argument("--project", default=None)
    compile_p.add_argument(
        "--no-typecheck", action="store_true",
        help="Legacy flag to disable bundle compression. frida-compile still checks types.",
    )
    compile_p.set_defaults(func=_cmd_compile)

    run_p = sub.add_parser("run", help="Compile (if needed), run on device, stream events")
    _add_target_args(run_p)
    run_p.set_defaults(func=_cmd_run)

    exec_p = sub.add_parser("exec", help="Compile inline TypeScript and run on device")
    exec_src = exec_p.add_mutually_exclusive_group(required=True)
    exec_src.add_argument("-c", "--code", default=None, help="Inline TypeScript snippet or module")
    exec_src.add_argument("--code-file", default=None, help="Path to a TypeScript snippet file")
    exec_p.add_argument("--hook-id", default="inline", help="Hook attribution id for snippets")
    _add_run_options(exec_p)
    exec_p.set_defaults(func=_cmd_exec)

    repl_p = sub.add_parser("repl", help="Edit -> recompile -> hot-reload loop")
    _add_target_args(repl_p)
    repl_p.add_argument("--max-seconds", type=float, default=None, help="Stop after N seconds")
    repl_p.set_defaults(func=_cmd_repl)

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except FridaCodeModeError as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

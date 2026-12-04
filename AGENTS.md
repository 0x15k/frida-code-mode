# Repository Guidelines

## Project Structure

- `frida_code_mode/` contains the Python SDK, CLI, MCP server, and device transports. Android and iOS server management live in `android/` and `ios/`.
- `agent/src/` contains the TypeScript runtime and generic hook examples. Node tests live in `agent/test/`, and Python tests live in `tests/` with shared doubles in `tests/fakes.py`.
- Read `CLAUDE.md` for repository conventions and `docs/CONTRACT.md` before changing public interfaces. Visual assets live in `assets/` and `docs/assets/`.

## Build and Test

- `python3 -m venv .venv && .venv/bin/pip install -e ".[dev]"` installs the toolkit and test tools on Python 3.10 or later. Add the `mcp` extra to run the MCP server locally.
- `.venv/bin/ruff check .` checks Python style and imports. `.venv/bin/pytest` runs the full suite with 100% statement and branch coverage required.
- `.venv/bin/pytest tests/test_cli.py --no-cov` runs one Python test file during iteration. Use descriptive `test_*` names and arrange, act, and assert with existing doubles.
- Run `npm ci`, `npm run typecheck`, `npm test`, and `npm run build` from `agent/` with Node.js 24 as in CI. The build writes `agent/build/agent.js`.

## Coding Conventions

Use four-space indentation in Python and two spaces in TypeScript. Follow existing `snake_case` Python and `camelCase` TypeScript names. Preserve immutable configuration and return new objects. Keep the engine target-agnostic and accept target identifiers through caller configuration. Update the embedded template and skill copies with their corresponding source files as specified in `CLAUDE.md`.

## Commits and Pull Requests

Work on `dev` and open pull requests from `dev` to `main`. Use Conventional Commit subjects such as `fix: preserve SSH forward cleanup`. Describe the behavior change, note public contract changes, and list verification commands and results. Link related issues when available. Keep generated bundles and scratch files out of commits.

# Local MCP server (stdio)

Back to the [README](../README.md).

`core/mcp_server.py` lets a local AI client (for example Claude Desktop or Claude Code) call the guardrail as three tools over the MCP stdio transport: `triage_intake_record`, `run_queue_sensor_digest`, and `verify_draft_egress`. It speaks newline-delimited JSON-RPC 2.0, advertises protocol revision 2025-06-18, uses only the standard library, and writes only JSON-RPC messages to stdout (diagnostics go to stderr, as the transport rules require).

```bash
python core/mcp_server.py --allowed-dir /path/to/intake_exports [--audit-log /path/to/audit.jsonl]
```

Boundaries:

- **Structured-only output.** Responses never contain free text, unknown fields, or raw identifiers, and error messages are fixed text.
- **Digest confinement.** Without `--allowed-dir`, digest calls are refused. With it, a target must resolve (symlinks followed) inside that directory; parent-directory components and symlinked `.json` files that point outside are refused, and errors never include paths. A local user who can change the folder while the server runs could race the check.
- **Annotations are not controls.** The MCP specification says clients must treat tool annotations such as `readOnlyHint` as untrusted unless the server is trusted. The server sets them accurately (they turn false when `--audit-log` is used) but the controls are the code paths, which IT should review.
- **IT approval first.** `mcp/mcp-security-manifest.json` lists what a named reviewer must approve before the command is enabled. `mcp/claude_desktop_config.example.json` is a template with placeholders for the script path, `--allowed-dir`, and `INTAKE_ANON_SALT`.
- **Not established.** Compatibility with any particular client or with MCP revisions newer than 2025-06-18, independent security review, and real-client safety. The server trusts the process that launches it.
- **Browser-only workstations.** A locked-down workstation that can only use a browser cannot launch a local stdio command. Those users can try the browser-based Glass-Box simulator (see [simulator-and-ci.md](simulator-and-ci.md)) to see the same controls, but it is a demonstration and does not replace running the local script.

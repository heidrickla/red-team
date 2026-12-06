---
name: ghidra
description: Static reverse engineering of native binaries with Ghidra to decompile functions, rank attack surface, extract strings and imports. Invoke when a task has a compiled artifact (ELF, PE, Mach-O, .so/.dll inside an APK or JAR) and needs to know what it does, which functions parse untrusted input, or where secrets and endpoints are embedded.
---

# Ghidra static analysis

Red-Team runs Ghidra's headless analyzer itself, as a background job, and the `ghidra_*` tools (MCP server tools, and `ghidra-*` CLI commands) start and read those jobs. Everything here reads a file. Nothing reaches a target, so scope and the network switches do not apply, but a stopped engagement refuses uploads.

## Lifecycle

1. Call `ghidra_status` once. It returns health, the Ghidra and JDK versions, limits and capabilities. If it fails, report the failure and stop. Do not retry in a loop.
2. Save the artifact inside the run directory, the same working directory the file tools use, and call `ghidra_analyze` with its relative path. It returns `{job_id, status}`. Uploading the same file twice creates two jobs, so keep the id. An absolute path, a `..` part, a symlink out of the run directory or a file over 256 MiB is refused.
3. Poll `ghidra_job` with that id until `status` is `done`. Analysis of a large binary takes minutes: poll, never upload again. `failed` and `cancelled` are final. `interrupted` means the analysis process vanished (a restart or a kill), and the file must be uploaded again for a new job. A second analysis may be refused while two are running; poll, then try again.
4. Query the finished job with the read tools below. Each returns JSON, clipped at 96 KB with an explicit truncation note. Narrow the query instead of reading a clipped page again.
5. Record what you learn as facts, and cite the job id and the function address in the finding. Close nothing: jobs expire after 14 days.

## The read tools

| Tool | Use |
|---|---|
| `ghidra_functions` | list functions, filter by name, display name or address, page with `offset` and `limit` |
| `ghidra_decompile` | C-like pseudocode of one function by address (`0x401000`) |
| `ghidra_strings` | printable strings; raise `min_length` instead of dumping everything |
| `ghidra_attack_surface` | functions ranked by the deterministic score (parsing, memory safety, command execution, crypto, indirect calls, JNI), filtered by `band`, `category` and `min_score` |

`ghidra_attack_surface` is a review prior, not a verdict. It says which functions to read first and never proves a vulnerability. Confirm every candidate in `ghidra_decompile`, and where it matters in the disassembly or with a proof of concept, before it becomes a finding.

## Reading order

1. `ghidra_attack_surface` with `band: "critical"`, then `band: "high"`, each with a small `limit`.
2. `ghidra_strings` with `min_length` around 8: endpoints, keys, debug flags, test accounts, SQL fragments, format strings.
3. `ghidra_decompile` each candidate. Follow its arguments back to their source (a JNI entry point, an exported symbol, an HTTP handler), and check the bounds and the error paths, not only the happy path.
4. Only then widen: more functions, imports, and references from the interesting string's address.

## Findings

A finding from this work names the job id, the function address, the pseudocode lines that show the defect, and what an attacker controls. A high score alone is never the evidence. Retesting a finding in a binary means analysing the fixed build as a new job and comparing the same function.

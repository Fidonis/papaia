---
adr: 0061
title: Run model-written code in a sandbox that needs no privilege
status: Proposed
date: 2026-12-31
deciders:
  - marko-boehm
tags:
  - security
  - sandbox
  - work
supersedes: null
superseded_by: null
---

# 0061. Run model-written code in a sandbox that needs no privilege

## Context

Calculations and data analyses need code that really runs (Fidonis/papaia#909). Documents
built from a company template (Fidonis/papaia#910) and the comparison of two documents
(Fidonis/papaia#911) need the same place to run. The code is written by a model, so it is
treated as hostile: it may have been steered by instructions planted in a document, a page or
a message.

The stack runs on a host the operator owns, next to the identity provider, the databases and
the files of every person. The sandbox therefore may not use the Docker socket, run
privileged or hold a capability; it must keep persons and conversations apart, have no
network unless the operator allows one, limit time, memory, processes and file sizes, and
reach no other service and no secret.

A container with no capabilities and Docker's default seccomp profile cannot create user,
mount, network or process namespaces (measured: `unshare` fails with `EPERM` for each), so
bubblewrap, nsjail and the like do not work without weakening the container. It can install a
further seccomp filter, set resource limits and, where the kernel has it, apply Landlock.

## Decision

### Two services, only one of which runs code

| Service | Image | What it holds | Network |
|---|---|---|---|
| `mcp-sandbox` | `ghcr.io/fidonis/papaia-sandbox` | token check, audit, the files of each session in memory, templates | the workplace, the identity provider, the audit |
| `papaia-sandbox-executor` | `ghcr.io/fidonis/papaia-sandbox-executor` | the Python environment the code runs in; no secret, no environment file, no volume but the control socket | **none** (`network_mode: none`) |

Both belong to the profile `sandbox`, which is off until the operator switches it on.

The gateway parses no file and runs no code. The executor connects to the gateway's Unix
socket (a volume the executor mounts read-only), takes one job at a time, and returns the
result. Every reply of the executor is treated as untrusted input. More runs in parallel
means more executor replicas (`SANDBOX_EXECUTORS`).

A person reaches the gateway as every other tool server of the core (ADR 0051): an exchanged
token of the audience `mcp-sandbox`, the check chain of `papaia-kit`, the role `work-user`,
one audit row per operation without code, file names or content. The interface is in
[docs/sandbox.md](../sandbox.md).

### One run

The supervisor of the executor is process 1 and non-dumpable, so a process of the same user
can neither read its memory or environment nor attach to it. For each job it

1. writes the files of the session into an empty work directory (a `tmpfs`),
2. starts a fresh interpreter (`fork` and `exec`: no memory of an earlier job is inherited)
   with an empty environment and no open descriptor but its own pipes; before the first line
   of the code this process
   - raises its own OOM score, sets limits for CPU time, address space, file size, open files
     and core dumps,
   - restricts file access with Landlock where the kernel offers it (the supervisor says at
     its start when it does not),
   - installs a seccomp filter that refuses other architectures and x32 calls, every socket
     but a connected pair, System V and POSIX message queues, shared memory and semaphores
     (they outlive processes and would carry data to the next job), `ptrace` and reading
     another process's memory, namespaces and mounts, `io_uring`, key rings, and changing the
     limits or priority of another process;
3. ends the run after `SANDBOX_TIMEOUT_SECONDS`;
4. kills every process but itself until none is left, collects the new and changed regular
   files of the work directory (no links, pipes or sockets), and empties every writable
   place (`/work`, `/tmp`, `/dev/shm`, `/dev/mqueue`), reaching each entry from an open
   folder so that no depth or length of names stops it, and resets the times of the work
   directory.

A step of the cleanup that fails ends the supervisor, and Docker starts a clean container.

The container itself is read-only, without capabilities, with `no-new-privileges`, limits for
memory, CPU and processes, and `tmpfs` mounts bounded in size and in number of files: empty
files take memory and no size. The supervisor refuses a work directory that could fill the
container's memory.

### Sessions and files

A session is a conversation of one person. The gateway keys files by the token's `sub` and
the session the calling client names; a person never names another person. Files are held in
memory only, are gone after their lifetime or a restart, and are bounded per file, session,
person and in total. They are neither backed up nor written to disk, and the gateway's
memory is not swapped. One person's runs take at most all executors but one at a time.

### Network

The executor never has a network interface but loopback. When the operator lists hosts
(`SANDBOX_NETWORK_ALLOW`), a second tool, `run_code_online`, appears; the workplace asks the
person to confirm each call. Its traffic goes from the code to a relay on the executor's
loopback, over a Unix socket to the gateway, and from there to `papaia-egress` (the single
exit of the stack), which allows exactly the listed hosts, refuses internal addresses and
records each connection. Without the list there is no relay and no route.

### Documents

Templates are files the operator puts under the configuration directory, mounted read-only
into the gateway; no tool changes them. Building a document and comparing two documents run as
programs of the image inside the executor, under the same limits as any run and never with a
network, because the files they read are untrusted. PDF and Excel files are written with
`reportlab`, `pypdf` and `openpyxl`; Word files are read and written with the standard library,
because the wheels of the usual library for them link an LGPL one. A comparison looks at the
text only: paragraphs, or sentences where a PDF is involved.

## What the isolation protects against, and what it does not

It protects against code that tries to read secrets or other persons' files, reach other
services or the internet, stay alive after its run, leave a process or a file for a later
run, or exhaust memory, processes or disk: there is nothing to read, no interface to use, no
process or file survives, and the limits are the kernel's.

It does **not** protect against

- a flaw of the Linux kernel: executor and host share one kernel, and code that exploits it
  leaves the sandbox. An operator who needs more runs the executor with a runtime that puts a
  second kernel between, such as gVisor or Kata Containers (a Compose override setting
  `runtime:`; not tested by this project);
- side channels of the shared processor;
- two runs written to talk to each other through what the kernel counts, or through timing:
  process and inode numbers of an executor go on from one run to the next;
- an executor taken over through such a flaw: it would see the jobs it is given afterwards,
  though never the token, the files of the store or a secret;
- a wrong or misleading result: what the code computes is as trustworthy as the model that
  wrote it;
- with the network allowed: the code can send the session's files to a listed host.

## Consequences

- **Positive**: code runs for persons of the workplace without a privilege on the host; the
  same place builds and compares documents.
- **Negative**: two more own images, one of them large (the scientific Python libraries); a
  run starts a new interpreter, so libraries are imported each time; an executor runs one job
  at a time.
- **Neutral**: the chat (`librechat`) is not offered the sandbox (decision of 2026-12-22 on
  Fidonis/papaia#909: new chat features are built in the workplace only).

## Alternatives considered

- **A container per run through the Docker API.** The strongest separation between runs, but
  whoever holds the Docker socket holds the host.
- **bubblewrap or nsjail per run.** Needs user namespaces the default seccomp profile blocks,
  or `CAP_SYS_ADMIN`.
- **WebAssembly (Pyodide or CPython for WASI).** A tighter boundary than system calls, but
  the data libraries are not there for WASI, and Pyodide is built for browsers and Node: its
  bridge to the host's JavaScript is no boundary by itself, and it is MPL-2.0.
- **A separate user id per run.** Needs `CAP_SETUID`.
- **Restarting the executor after every run.** A clean container each time, but Docker delays
  the restart of a container that ends often.
- **A network for the executor with an allow list of its own.** An internal network still
  reaches the host's bridge address; `papaia-egress` already checks allow lists and internal
  addresses.

## References

- Fidonis/papaia#909, Fidonis/papaia#910, Fidonis/papaia#911
- [ADR 0050](./0050-extract-document-text-for-the-workplace-with-tika-behind-a-gate.md)
- [ADR 0051](./0051-offer-web-search-to-persons-through-a-server-of-the-core.md)
- [docs/sandbox.md](../sandbox.md), [docs/egress.md](../egress.md)

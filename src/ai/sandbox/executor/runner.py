"""The first and only program of a run: lock the process down, then run the code.

The supervisor starts it as a fresh interpreter with an empty environment and the request on
standard input (executor.py). Nothing of the request is read after the lockdown, and nothing
here trusts what the code leaves behind: the supervisor kills and cleans up.
"""

from __future__ import annotations

import json
import os
import sys
import traceback

# The interpreter runs isolated (-I), which leaves the script's own folder off the path.
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

import lockdown  # noqa: E402

# Read and execute: the interpreter and its libraries. Not the control socket's folder.
READABLE = (
    "/usr", "/lib", "/etc", "/opt/papaia-sandbox", "/proc", "/dev/null", "/dev/zero",
    "/dev/urandom", "/dev/random",
)


def confine(config: dict) -> None:
    """Every restriction of the run; raises when one the run depends on cannot be set."""
    lockdown.first_to_be_killed()
    lockdown.limit(config["cpu_seconds"], config["memory_bytes"], config["file_bytes"])
    writable = tuple(config["writable"]) + ("/dev/null",)
    lockdown.landlock(READABLE, writable)
    lockdown.install_filter(bool(config["network"]))


def run(source: str) -> int:
    scope = {"__name__": "__main__", "__builtins__": __builtins__}
    try:
        exec(compile(source, "<code>", "exec"), scope)  # noqa: S102 - that is the service
    except SystemExit as error:
        if error.code is None:
            return 0
        if isinstance(error.code, int):
            return error.code
        print(error.code, file=sys.stderr)
        return 1
    except BaseException as error:  # noqa: BLE001 - whatever the code raises is its result
        # Without the frame of this function: the traceback starts in the code.
        trace = error.__traceback__.tb_next if error.__traceback__ else None
        traceback.print_exception(type(error), error, trace)
        return 1
    return 0


def main() -> int:
    config = json.loads(sys.stdin.buffer.readline())
    request = sys.stdin.buffer.read()
    # The request is consumed; the code gets an empty standard input.
    with open(os.devnull, "rb") as empty:
        os.dup2(empty.fileno(), 0)
    confine(config)
    if config["mode"] == "code":
        return run(request.decode("utf-8"))
    if config["mode"] == "document":
        # After the lockdown: the files it reads may come from anyone.
        import documents

        return documents.main(request.decode("utf-8"))
    raise SystemExit(f"unknown mode {config['mode']}")


if __name__ == "__main__":
    code = 1
    try:
        code = main()
    except BaseException:  # noqa: BLE001 - os._exit below would swallow the reason
        traceback.print_exc()
    finally:
        for stream in (sys.stdout, sys.stderr):
            try:
                stream.flush()
            except (OSError, ValueError):
                pass
        # Ends at once: threads or exit handlers the code left behind do not delay the run.
        os._exit(code & 0xFF)

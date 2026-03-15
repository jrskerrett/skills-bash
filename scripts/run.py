#!/usr/bin/env python3
"""
Bash execution script for OpenClaw bash skill.
Runs shell commands on Beast and returns output.

Security features:
- Audit log: all commands logged to ~/.openclaw/logs/bash-audit.log
- Denylist: blocks obviously destructive patterns
- Rate limiting: max 60 commands/hour, alerts on breach
- Integrity: SHA256 of this file is referenced in SKILL.md

Usage:
  python run.py "<command>"
  python run.py --file <script_path>
  python run.py --timeout 30 "<command>"
"""

import sys
import os
import json
import subprocess
import argparse
import shlex
import hashlib
import time
import re
from pathlib import Path
from datetime import datetime

# ── Config ─────────────────────────────────────────────────────────────────────
DEFAULT_TIMEOUT = 30
MAX_TIMEOUT     = 300
MAX_OUTPUT      = 50_000
SHELL           = "/bin/bash"
HOME            = Path.home()
DEFAULT_CWD     = str(HOME)

LOG_DIR         = HOME / ".openclaw" / "logs"
AUDIT_LOG       = LOG_DIR / "bash-audit.log"
RATE_STATE      = LOG_DIR / "bash-rate.json"

RATE_LIMIT      = 60    # max commands per hour
RATE_WINDOW     = 3600  # seconds

# ── Denylist — patterns that require explicit --force flag ─────────────────────
DENYLIST = [
    r"rm\s+-rf\s+/",           # rm -rf /
    r"rm\s+-rf\s+~",           # rm -rf ~
    r"dd\s+if=",               # dd disk operations
    r"mkfs\.",                 # filesystem format
    r":\(\)\{.*\}",            # fork bomb
    r"chmod\s+-R\s+777\s+/",   # recursive 777 on root
    r">\s*/dev/sda",           # write to raw disk
    r"shred\s+",               # shred files
    r"wipefs",                 # wipe filesystem signatures
]

# ── Audit logging ──────────────────────────────────────────────────────────────

def ensure_log_dir():
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    # Lock down log dir
    LOG_DIR.chmod(0o700)


def audit_log(command: str, cwd: str, result: dict):
    ensure_log_dir()
    entry = {
        "ts": datetime.utcnow().isoformat() + "Z",
        "cmd": command,
        "cwd": cwd,
        "rc": result.get("returncode"),
        "success": result.get("success"),
    }
    with open(AUDIT_LOG, "a") as f:
        f.write(json.dumps(entry) + "\n")


# ── Rate limiting ──────────────────────────────────────────────────────────────

def check_rate_limit() -> tuple[bool, int]:
    """Returns (allowed, count_this_hour)."""
    ensure_log_dir()
    now = time.time()

    state = {"calls": []}
    if RATE_STATE.exists():
        try:
            state = json.loads(RATE_STATE.read_text())
        except Exception:
            pass

    # Prune old entries
    state["calls"] = [t for t in state["calls"] if now - t < RATE_WINDOW]
    count = len(state["calls"])

    if count >= RATE_LIMIT:
        RATE_STATE.write_text(json.dumps(state))
        return False, count

    state["calls"].append(now)
    RATE_STATE.write_text(json.dumps(state))
    return True, count + 1


# ── Denylist check ─────────────────────────────────────────────────────────────

def check_denylist(command: str) -> str | None:
    """Returns the matched pattern if denied, else None."""
    for pattern in DENYLIST:
        if re.search(pattern, command, re.IGNORECASE):
            return pattern
    return None


# ── Helpers ────────────────────────────────────────────────────────────────────

def truncate(text: str, limit: int = MAX_OUTPUT) -> str:
    if len(text) <= limit:
        return text
    half = limit // 2
    return text[:half] + f"\n\n... [truncated {len(text) - limit} chars] ...\n\n" + text[-half:]


def run_command(command: str, cwd: str = DEFAULT_CWD, timeout: int = DEFAULT_TIMEOUT) -> dict:
    try:
        result = subprocess.run(
            command,
            shell=True,
            executable=SHELL,
            capture_output=True,
            text=True,
            timeout=timeout,
            cwd=cwd,
            env={**os.environ, "TERM": "xterm-256color"}
        )
        return {
            "success": result.returncode == 0,
            "returncode": result.returncode,
            "stdout": truncate(result.stdout),
            "stderr": truncate(result.stderr),
            "command": command,
            "cwd": cwd,
        }
    except subprocess.TimeoutExpired:
        return {
            "success": False,
            "returncode": -1,
            "stdout": "",
            "stderr": f"Command timed out after {timeout}s",
            "command": command,
            "cwd": cwd,
        }
    except Exception as e:
        return {
            "success": False,
            "returncode": -1,
            "stdout": "",
            "stderr": f"Execution error: {e}",
            "command": command,
            "cwd": cwd,
        }


def format_result(result: dict) -> str:
    lines = []
    if result["stdout"]:
        lines.append(result["stdout"].rstrip())
    if result["stderr"]:
        lines.append(f"[stderr]\n{result['stderr'].rstrip()}")
    if not result["success"] and result["returncode"] != 0:
        lines.append(f"[exit code: {result['returncode']}]")
    return "\n".join(lines) if lines else "[no output]"


# ── Main ───────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="Run bash commands on Beast")
    parser.add_argument("command", nargs="?", help="Shell command to run")
    parser.add_argument("--file", help="Path to script file to run")
    parser.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT)
    parser.add_argument("--cwd", default=DEFAULT_CWD)
    parser.add_argument("--json", action="store_true", help="Output raw JSON")
    parser.add_argument("--force", action="store_true",
                        help="Bypass denylist (use only for explicitly approved destructive ops)")

    args = parser.parse_args()
    timeout = min(args.timeout, MAX_TIMEOUT)

    # Determine command
    if args.file:
        script = Path(args.file).expanduser()
        if not script.exists():
            print(f"Error: script not found: {script}", file=sys.stderr)
            sys.exit(1)
        command = f"bash {shlex.quote(str(script))}"
    elif args.command:
        command = args.command
    else:
        command = sys.stdin.read().strip()
        if not command:
            parser.print_help()
            sys.exit(1)

    # ── Denylist check ─────────────────────────────────────────────────────────
    if not args.force:
        matched = check_denylist(command)
        if matched:
            msg = (
                f"[BLOCKED] Command matches denylist pattern: {matched}\n"
                f"Command: {command}\n"
                f"If this is intentional, rerun with --force and confirm with Jon first."
            )
            print(msg, file=sys.stderr)
            result = {"success": False, "returncode": -2, "stdout": "", "stderr": msg,
                      "command": command, "cwd": args.cwd}
            audit_log(command, args.cwd, result)
            sys.exit(2)

    # ── Rate limit check ───────────────────────────────────────────────────────
    allowed, count = check_rate_limit()
    if not allowed:
        msg = (
            f"[RATE LIMITED] {count} commands run in the last hour (limit: {RATE_LIMIT}).\n"
            "This may indicate a prompt injection loop. Tell Jon before continuing."
        )
        print(msg, file=sys.stderr)
        sys.exit(3)

    if count > RATE_LIMIT * 0.8:
        print(f"[WARNING] {count}/{RATE_LIMIT} commands used this hour.", file=sys.stderr)

    # ── Execute ────────────────────────────────────────────────────────────────
    result = run_command(command, cwd=args.cwd, timeout=timeout)

    # ── Audit log ──────────────────────────────────────────────────────────────
    audit_log(command, args.cwd, result)

    # ── Output ─────────────────────────────────────────────────────────────────
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(format_result(result))
        if not result["success"]:
            sys.exit(result["returncode"] if result["returncode"] != 0 else 1)


if __name__ == "__main__":
    main()

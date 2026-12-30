#!/usr/bin/env python3
"""Run a command in a pseudo-terminal and record what it writes, and when.

Usage: python3 -I record.py SPEC.json

SPEC.json holds command, args, columns, rows, env, cwd, timeoutMs, input,
stdoutFile, stdoutClosed and jobControl. Each read from the terminal becomes one JSON line
on standard output, {"at": milliseconds, "data": base64}. The last line is
{"end": {...}} with the exit status or signal and the terminal settings check.

The command runs in a new session whose leader is a small wrapper process. The
wrapper reads the terminal settings before and after the command while the
session is still alive, because some systems revoke the terminal as soon as
its session leader exits.
"""

import base64
import fcntl
import json
import os
import resource
import select
import signal
import struct
import subprocess
import sys
import termios
import time

# Set by the kernel while input is pending, so it says nothing about the command.
IGNORED_LOCAL_FLAGS = getattr(termios, "PENDIN", 0)

# What the session leader writes to the terminal when the command is suspended.
STOPPED = b"[stopped]"

# Signals that a terminal raises for a control character.
TERMINAL_SIGNALS = {"SIGINT": termios.VINTR, "SIGQUIT": termios.VQUIT, "SIGTSTP": termios.VSUSP}


def terminal_settings():
    settings = termios.tcgetattr(0)
    settings[3] &= ~IGNORED_LOCAL_FLAGS
    settings[6] = [c.hex() if isinstance(c, bytes) else c for c in settings[6]]
    return settings


def set_controlling_terminal(slave):
    if hasattr(os, "login_tty"):
        os.login_tty(slave)
        return
    os.setsid()
    fcntl.ioctl(slave, termios.TIOCSCTTY, 0)
    for fd in (0, 1, 2):
        os.dup2(slave, fd)
    if slave > 2:
        os.close(slave)


def run_command(spec):
    """Replace this forked process with the command. Does not return."""
    try:
        if spec.get("jobControl"):
            # SIGTTOU is still ignored here, so the terminal can be claimed.
            os.setpgid(0, 0)
            os.tcsetpgrp(0, os.getpid())
        # SIGQUIT would leave a core dump of the runtime.
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        for name in ("SIGINT", "SIGQUIT", "SIGTERM", "SIGHUP", "SIGPIPE", "SIGTSTP", "SIGTTOU"):
            signal.signal(getattr(signal, name), signal.SIG_DFL)
        if spec.get("stdoutFile"):
            fd = os.open(spec["stdoutFile"], os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
            os.dup2(fd, 1)
            os.close(fd)
        elif spec.get("stdoutClosed"):
            read_end, write_end = os.pipe()
            os.close(read_end)
            os.dup2(write_end, 1)
            os.close(write_end)
        if spec.get("cwd"):
            os.chdir(spec["cwd"])
        argv = [spec["command"], *spec.get("args", [])]
        os.execvpe(spec["command"], argv, spec["env"])
    except BaseException as error:  # noqa: BLE001, the fork must never fall through
        os.write(2, f"record.py: cannot start the command: {error}\n".encode())
    os._exit(127)


def lead_session(spec, slave, report, release):
    """Session leader: run the command, report how it ended, wait to be released."""
    set_controlling_terminal(slave)
    for name in ("SIGINT", "SIGQUIT", "SIGTERM", "SIGHUP", "SIGTSTP", "SIGTTOU"):
        signal.signal(getattr(signal, name), signal.SIG_IGN)
    before = terminal_settings()
    pid = os.fork()
    if pid == 0:
        os.close(report)
        os.close(release)
        run_command(spec)
    _, status = os.waitpid(pid, os.WUNTRACED)
    while os.WIFSTOPPED(status):
        os.write(2, STOPPED)
        _, status = os.waitpid(pid, os.WUNTRACED)
    try:
        changed = before != terminal_settings()
    except termios.error:
        # The terminal is gone.
        changed = None
    result = {"status": None, "signal": None, "termiosChanged": changed}
    if os.WIFSIGNALED(status):
        result["signal"] = signal.Signals(os.WTERMSIG(status)).name
    else:
        result["status"] = os.WEXITSTATUS(status)
    os.write(report, json.dumps(result).encode())
    os.close(report)
    # The terminal stays alive until the recorder has read all of the output.
    os.read(release, 1)
    os._exit(0)


def process_tree(leader):
    """The leader, its descendants and everything left in its process group."""
    try:
        listing = subprocess.run(
            ["ps", "-A", "-o", "pid=,ppid=,pgid="],
            capture_output=True,
            text=True,
            check=True,
            timeout=10,
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return [leader]
    rows = [tuple(map(int, line.split())) for line in listing.splitlines() if line.strip()]
    found = {leader} | {pid for pid, _, pgid in rows if pgid == leader}
    grew = True
    while grew:
        more = {pid for pid, ppid, _ in rows if ppid in found} - found
        found |= more
        grew = bool(more)
    found.discard(os.getpid())
    return list(found)


def kill_session(leader):
    for pid in process_tree(leader):
        try:
            os.kill(pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass


def emit(record):
    sys.stdout.write(json.dumps(record) + "\n")


def send_signal(master, name):
    if name in TERMINAL_SIGNALS:
        character = termios.tcgetattr(master)[6][TERMINAL_SIGNALS[name]]
        os.write(master, character)
    else:
        os.killpg(os.tcgetpgrp(master), getattr(signal, name))


def record(spec):
    master, slave = os.openpty()
    size = struct.pack("HHHH", spec["rows"], spec["columns"], 0, 0)
    fcntl.ioctl(slave, termios.TIOCSWINSZ, size)
    report_read, report_write = os.pipe()
    release_read, release_write = os.pipe()
    started = time.monotonic()
    leader = os.fork()
    if leader == 0:
        try:
            os.close(master)
            os.close(report_read)
            os.close(release_write)
            lead_session(spec, slave, report_write, release_read)
        finally:
            os._exit(127)
    os.close(slave)
    os.close(report_write)
    os.close(release_read)

    def stop(signum, _frame):
        kill_session(leader)
        os._exit(128 + signum)

    for name in ("SIGINT", "SIGTERM", "SIGHUP"):
        signal.signal(getattr(signal, name), stop)

    deadline = started + spec["timeoutMs"] / 1000
    steps = list(spec.get("input") or [])
    seen = bytearray()
    step_ready_at = None
    step_started = started
    report = bytearray()
    result = None
    reported_at = None
    last_read = started
    terminal_open = True
    timed_out = False
    watched = [master, report_read]
    try:
        while True:
            now = time.monotonic()
            if result is not None:
                quiet = now - max(last_read, reported_at)
                if not terminal_open or quiet >= 0.1 or now - reported_at >= 5:
                    break
            elif now >= deadline:
                timed_out = True
                break
            ready, _, _ = select.select(watched, [], [], 0.01)
            if master in ready:
                try:
                    data = os.read(master, 65536)
                except OSError:
                    data = b""
                if data:
                    last_read = time.monotonic()
                    seen.extend(data)
                    emit(
                        {
                            "at": round((last_read - started) * 1000, 3),
                            "data": base64.b64encode(data).decode(),
                        }
                    )
                else:
                    terminal_open = False
                    watched.remove(master)
            if report_read in ready:
                part = os.read(report_read, 4096)
                if part:
                    report.extend(part)
                else:
                    watched.remove(report_read)
                    result = json.loads(report) if report else {}
                    reported_at = time.monotonic()
            if steps and result is None:
                step = steps[0]
                now = time.monotonic()
                if step_ready_at is None:
                    text = step.get("waitFor")
                    if text is None:
                        step_ready_at = step_started + step.get("delayMs", 0) / 1000
                    else:
                        found = seen.find(text.encode())
                        if found >= 0:
                            del seen[: found + len(text.encode())]
                            step_ready_at = now + step.get("delayMs", 0) / 1000
                if step_ready_at is not None and now >= step_ready_at:
                    if step.get("hangup"):
                        terminal_open = False
                        watched.remove(master)
                        os.close(master)
                    elif step.get("signal"):
                        send_signal(master, step["signal"])
                    else:
                        os.write(master, step.get("send", "").encode())
                    steps.pop(0)
                    step_ready_at = None
                    step_started = now
    finally:
        kill_session(leader)
        os.close(release_write)
        try:
            os.waitpid(leader, 0)
        except ChildProcessError:
            pass
    end = {"status": None, "signal": None, "termiosChanged": None}
    end.update(result or {})
    end["timedOut"] = timed_out
    end["unsentInput"] = len(steps)
    emit({"end": end})


if __name__ == "__main__":
    with open(sys.argv[1], encoding="utf-8") as handle:
        record(json.load(handle))

"""Driving saltus and the stock wormhole client from the tests."""

import filecmp
import os
import pty
import re
import select
import signal
import socket
import time

TIMEOUT = 60


def free_port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def wait_for(port):
    deadline = time.monotonic() + TIMEOUT
    while time.monotonic() < deadline:
        try:
            socket.create_connection(("127.0.0.1", port), timeout=1).close()
            return
        except OSError:
            time.sleep(0.1)
    raise RuntimeError(f"nothing listening on port {port}")


class Clients:
    def __init__(self, arguments, mailbox_port, relay_port):
        mailbox = f"ws://127.0.0.1:{mailbox_port}/v1"
        self.saltus_command = str(arguments.saltus.resolve())
        self.saltus_options = ["--mailbox", mailbox, "--transit", f"127.0.0.1:{relay_port}"]
        self.wormhole_prefix = [
            arguments.wormhole,
            f"--relay-url={mailbox}",
            f"--transit-helper=tcp:127.0.0.1:{relay_port}",
        ]

    def send(self, client, code, what, text):
        if client == "saltus":
            paths = what if isinstance(what, list) else [what]
            operand = ["--text", what] if text else paths
            return [self.saltus_command, "send", *operand, *self.saltus_options]
        operand = ["--text", what] if text else [what]
        return [*self.wormhole_prefix, "send", "--hide-progress", f"--code={code}", *operand]

    def receive(self, client, code, output, replace=False):
        if client == "saltus":
            options = ["--yes", "--output", str(output), *self.saltus_options]
            if replace:
                options.append("--replace")
            return [self.saltus_command, "receive", code, *options]
        return [*self.wormhole_prefix, "receive", "--hide-progress", "--accept-file", code]


class Terminal:
    """A saltus on a terminal, which is where it also deals with nearby devices."""

    def __init__(self, command, environment=None):
        self.process_id, self.descriptor = pty.fork()
        if self.process_id == 0:
            os.execve(command[0], command, environment or os.environ)
        self.text = ""
        self.exited = False

    def wait_for(self, pattern):
        deadline = time.monotonic() + TIMEOUT
        while time.monotonic() < deadline:
            found = re.search(pattern, self.text)
            if found:
                return found
            self.read()
        raise AssertionError(f"never saw {pattern!r} in:\n{self.text}")

    def type(self, text):
        os.write(self.descriptor, text.encode())

    def finish(self):
        deadline = time.monotonic() + TIMEOUT
        while time.monotonic() < deadline:
            self.read()
            process_id, status = os.waitpid(self.process_id, os.WNOHANG)
            if process_id:
                self.exited = True
                return os.waitstatus_to_exitcode(status)
        raise AssertionError(f"still running:\n{self.text}")

    def kill(self):
        if not self.exited:
            os.kill(self.process_id, signal.SIGKILL)
            os.waitpid(self.process_id, 0)
        os.close(self.descriptor)

    def read(self):
        if not select.select([self.descriptor], [], [], 0.1)[0]:
            return
        try:
            self.text += os.read(self.descriptor, 65536).decode(errors="replace")
        except OSError:
            time.sleep(0.1)


def assert_same_tree(expected, actual):
    comparison = filecmp.dircmp(expected, actual, shallow=False)
    differences = comparison.left_only + comparison.right_only + comparison.diff_files
    if differences:
        raise AssertionError(f"{actual} differs: {differences}")
    for name in comparison.common_dirs:
        assert_same_tree(expected / name, actual / name)

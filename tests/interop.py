#!/usr/bin/env python3
"""Transfers between saltus and the stock wormhole client through local servers.

Needs magic-wormhole, magic-wormhole-mailbox-server and magic-wormhole-transit-relay.
"""

import argparse
import filecmp
import os
import pty
import random
import re
import select
import shutil
import signal
import socket
import subprocess
import tempfile
import time
from pathlib import Path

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


def transfer(clients, sender, receiver, what, output, text=False, replace=False, fails=False):
    code = f"{random.randint(100, 999)}-test-words"
    sending = subprocess.Popen(
        clients.send(sender, code, what, text),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        if sender == "saltus":
            code = sending.stdout.readline().removeprefix("code: ").strip()

        try:
            received = subprocess.run(
                clients.receive(receiver, code, output, replace),
                cwd=output,
                capture_output=True,
                text=True,
                timeout=TIMEOUT,
            )
            sent_out, sent_err = sending.communicate(timeout=TIMEOUT)
        except subprocess.TimeoutExpired as expired:
            sending.kill()
            sent_out, sent_err = sending.communicate()
            raise AssertionError(
                f"{what}: timed out\nsender: {sent_out}{sent_err}\n"
                f"receiver: {expired.stdout}{expired.stderr}"
            ) from expired
    finally:
        sending.kill()

    outcomes = (bool(sending.returncode), bool(received.returncode))
    if outcomes != (fails, fails):
        raise AssertionError(
            f"sender {sending.returncode}: {sent_out}{sent_err}\n"
            f"receiver {received.returncode}: {received.stdout}{received.stderr}"
        )
    return received.stdout + received.stderr


def resume_and_reuse(clients, root):
    folder = root / "photos"
    folder.mkdir()
    unchanged = folder / "unchanged.bin"
    unchanged.write_bytes(os.urandom(2 * 1024 * 1024))
    edited = folder / "edited.txt"
    edited.write_text("first")

    output = root / "resumed"
    (output / "photos").mkdir(parents=True)
    (output / "photos" / "edited.txt").write_text("in the way")

    transfer(clients, "saltus", "saltus", str(folder), output, fails=True)
    assert (output / "photos" / "edited.txt").read_text() == "in the way"

    report = transfer(clients, "saltus", "saltus", str(folder), output, replace=True)
    assert "received 0B" in report, report
    assert_same_tree(folder, output / "photos")
    print("ok  saltus -> saltus: resumes after a failed commit")

    edited.write_text("second")
    report = transfer(clients, "saltus", "saltus", str(folder), output, replace=True)
    assert "received 6B" in report, report
    assert_same_tree(folder, output / "photos")
    print("ok  saltus -> saltus: sends only what changed")


def decline_before_connecting(clients, root):
    source = root / "declined.bin"
    source.write_bytes(b"x" * 1000)
    sending = subprocess.Popen(
        clients.send("saltus", None, str(source), text=False),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        code = sending.stdout.readline().removeprefix("code: ").strip()
        command = clients.receive("saltus", code, root / "declined")
        command.remove("--yes")
        received = subprocess.run(
            command,
            input="n\n",
            capture_output=True,
            text=True,
            timeout=TIMEOUT,
        )
        _, sent_err = sending.communicate(timeout=TIMEOUT)
    finally:
        sending.kill()

    assert sending.returncode and received.returncode, "a declined offer succeeded"
    assert "declined.bin" in received.stdout, received.stdout
    assert "connected" not in sent_err + received.stderr, sent_err + received.stderr
    assert not (root / "declined").exists()


def several_paths(clients, root):
    sources = root / "several"
    (sources / "notes").mkdir(parents=True)
    (sources / "notes" / "a.txt").write_text("a")
    (sources / "one.bin").write_bytes(os.urandom(5000))
    paths = [str(sources / "notes"), str(sources / "one.bin")]

    for receiver, inside in (("saltus", "."), ("wormhole", "saltus-files")):
        output = root / f"several to {receiver}"
        output.mkdir()
        transfer(clients, "saltus", receiver, paths, output)
        assert_same_tree(sources, output / inside)


def compare_verifiers(clients, root):
    output = root / "verified"
    output.mkdir()
    for receiver, answer in (("wormhole", "y"), ("saltus", "y"), ("saltus", "n")):
        sending = subprocess.Popen(
            [*clients.send("saltus", None, "checked", text=True), "--verify"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            code = sending.stdout.readline().removeprefix("code: ").strip()
            sending.stdin.write(f"{answer}\n")
            sending.stdin.flush()
            received = subprocess.run(
                [*clients.receive(receiver, code, output), "--verify"],
                cwd=output,
                input="y\n",
                capture_output=True,
                text=True,
                timeout=TIMEOUT,
            )
            sent_out, sent_err = sending.communicate(timeout=TIMEOUT)
        finally:
            sending.kill()

        transcript = sent_out + sent_err + received.stdout + received.stderr
        expected = answer == "n"
        assert bool(sending.returncode) == expected, transcript
        assert bool(received.returncode) == expected, transcript
        assert ("checked" in received.stdout) != expected, transcript
        if receiver == "wormhole":
            hexadecimal = sent_out.split("for stock wormhole: ")[1].split()[0]
            assert hexadecimal in received.stdout + received.stderr, transcript
        else:
            words = sent_out.split("verifier: ")[1].splitlines()[0]
            assert words in received.stdout, transcript


def reject_wrong_code(clients, receiver, output):
    sending = subprocess.Popen(
        clients.send("saltus", None, "secret", text=True),
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
    )
    try:
        code = sending.stdout.readline().removeprefix("code: ").strip()
        wrong = code.split("-")[0] + "-wrong-words"
        received = subprocess.run(
            clients.receive(receiver, wrong, output),
            capture_output=True,
            text=True,
            timeout=TIMEOUT,
        )
        sending.communicate(timeout=TIMEOUT)
    finally:
        sending.kill()

    assert sending.returncode and received.returncode, "a wrong code was accepted"
    assert "secret" not in received.stdout, received.stdout


class Terminal:
    """A saltus on a terminal, which is where it also deals with nearby devices."""

    def __init__(self, command):
        self.process_id, self.descriptor = pty.fork()
        if self.process_id == 0:
            os.execv(command[0], command)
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


def code_or_nearby(clients, root):
    source = root / "raced.bin"
    source.write_bytes(os.urandom(5000))
    command = clients.send("saltus", None, str(source), text=False)

    output = root / "code won"
    output.mkdir()
    sending = Terminal(command)
    try:
        code = sending.wait_for(r"code: (\S+)\r").group(1)
        sending.wait_for("nearby device")
        subprocess.run(
            clients.receive("saltus", code, output),
            capture_output=True,
            check=True,
            timeout=TIMEOUT,
        )
        assert sending.finish() == 0, sending.text
    finally:
        sending.kill()
    assert filecmp.cmp(source, output / source.name, shallow=False)

    output = root / "nearby won"
    name = f"interop-{os.getpid()}"
    receiving = subprocess.Popen(
        [clients.saltus_command, "receive", "--nearby", "--yes", "--name", name, "-o", output],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    sending = Terminal(command)
    try:
        number = sending.wait_for(rf"\[(\d+)\] {name} ").group(1)
        sending.type(f"{number}\n")
        assert sending.finish() == 0, sending.text
        assert receiving.wait(timeout=TIMEOUT) == 0
    finally:
        sending.kill()
        receiving.kill()
    assert filecmp.cmp(source, output / source.name, shallow=False)


def receive_from_either(clients, root):
    source = root / "either.bin"
    source.write_bytes(os.urandom(5000))
    name = f"interop-box-{os.getpid()}"

    def receiver(output):
        command = [clients.saltus_command, "receive", "--yes", "--name", name]
        return Terminal([*command, "--output", str(output), *clients.saltus_options])

    output = root / "typed"
    output.mkdir()
    sending = subprocess.Popen(
        [*clients.send("saltus", None, str(source), text=False), "--code"],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
    )
    receiving = receiver(output)
    try:
        code = sending.stdout.readline().removeprefix("code: ").strip()
        receiving.wait_for("code: ")
        receiving.type(f"{code}\r")
        assert receiving.finish() == 0, receiving.text
        sending.communicate(timeout=TIMEOUT)
    finally:
        receiving.kill()
        sending.kill()
    assert filecmp.cmp(source, output / source.name, shallow=False)

    output = root / "offered"
    receiving = receiver(output)
    try:
        receiving.wait_for("code: ")
        sending = subprocess.Popen(
            [clients.saltus_command, "send", "--to", name, str(source)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            receiving.wait_for(r"accept\? ")
            receiving.type("y\n")
            assert receiving.finish() == 0, receiving.text
            assert sending.wait(timeout=TIMEOUT) == 0
        finally:
            sending.kill()
    finally:
        receiving.kill()
    assert filecmp.cmp(source, output / source.name, shallow=False)


def pair_and_send(clients, root):
    mailbox = clients.saltus_options[:2]
    homes = {name: root / f"config {name}" for name in ("desk", "laptop")}
    environments = {
        name: {**os.environ, "XDG_CONFIG_HOME": str(home)} for name, home in homes.items()
    }

    def saltus(owner, *arguments, **options):
        return subprocess.Popen(
            [clients.saltus_command, *arguments],
            env=environments[owner],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            **options,
        )

    first = saltus("desk", "pair", "--name", "desk", *mailbox)
    try:
        code = first.stdout.readline().removeprefix("code: ").strip()
        second = saltus("laptop", "pair", code, "--name", "laptop", *mailbox)
        try:
            first.stdin.write("y\n")
            first.stdin.flush()
            _, second_errors = second.communicate("y\n", timeout=TIMEOUT)
            _, first_errors = first.communicate(timeout=TIMEOUT)
        finally:
            second.kill()
    finally:
        first.kill()
    assert first.returncode == 0 and second.returncode == 0, first_errors + second_errors

    source = root / "to a contact.bin"
    source.write_bytes(os.urandom(300000))

    def deliver(sender_name, output, answer, fails=False):
        output.mkdir()
        previous = os.environ["XDG_CONFIG_HOME"] if "XDG_CONFIG_HOME" in os.environ else None
        os.environ["XDG_CONFIG_HOME"] = str(homes["laptop"])
        receiving = Terminal(
            [clients.saltus_command, "receive", "--no-relay", "--output", str(output), *mailbox]
        )
        if previous is None:
            del os.environ["XDG_CONFIG_HOME"]
        else:
            os.environ["XDG_CONFIG_HOME"] = previous

        try:
            receiving.wait_for("code: ")
            sending = saltus(sender_name, "send", "--to", "laptop", "--no-relay", str(source))
            try:
                if answer is None:
                    _, errors = sending.communicate(timeout=TIMEOUT)
                    assert sending.returncode, errors
                    assert "accept?" not in receiving.text, receiving.text
                    assert not list(output.iterdir())
                    return
                receiving.wait_for(r"from desk \(contact\)(?s:.*)accept\? ")
                receiving.type(f"{answer}\n")
                assert bool(receiving.finish()) == fails, receiving.text
                _, errors = sending.communicate(timeout=TIMEOUT)
                assert bool(sending.returncode) == fails, errors
            finally:
                sending.kill()
        finally:
            receiving.kill()

    stranger = root / "config stranger"
    (stranger / "saltus").mkdir(parents=True)
    known = (homes["desk"] / "saltus" / "contacts.json").read_text()
    (stranger / "saltus" / "contacts.json").write_text(known)
    environments["stranger"] = {**os.environ, "XDG_CONFIG_HOME": str(stranger)}
    deliver("stranger", root / "from a stranger", None, fails=True)

    deliver("desk", root / "declined by contact", "n", fails=True)
    assert not list((root / "declined by contact").iterdir())

    deliver("desk", root / "from contact", "y")
    assert filecmp.cmp(source, root / "from contact" / source.name, shallow=False)


def stream_from_stdin(clients, root):
    data = os.urandom(3 * 1024 * 1024 + 5)
    for receiver in ("saltus", "wormhole"):
        output = root / f"streamed to {receiver}"
        output.mkdir()
        sending = subprocess.Popen(
            clients.send("saltus", None, "-", text=False),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            code = sending.stdout.readline().decode().removeprefix("code: ").strip()
            receiving = subprocess.Popen(
                clients.receive(receiver, code, output),
                cwd=output,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            try:
                _, sent_errors = sending.communicate(data, timeout=TIMEOUT)
                _, received_errors = receiving.communicate(timeout=TIMEOUT)
            finally:
                receiving.kill()
        finally:
            sending.kill()

        assert sending.returncode == 0 and receiving.returncode == 0, sent_errors + received_errors
        assert (output / "stdin").read_bytes() == data
        assert not list(output.glob(".saltus-*"))


def receive_into_pipe(clients, root):
    source = root / "piped.bin"
    source.write_bytes(os.urandom(2 * 1024 * 1024 + 3))
    folder = root / "not piped"
    folder.mkdir()
    (folder / "a").write_text("a")

    cases = [("saltus", source), ("wormhole", source), ("saltus", folder)]
    for number, (sender, what) in enumerate(cases):
        code = f"{300 + number}-pipe-test"
        sending = subprocess.Popen(
            clients.send(sender, code, str(what), text=False),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            if sender == "saltus":
                code = sending.stdout.readline().decode().removeprefix("code: ").strip()
            received = subprocess.run(
                [*clients.receive("saltus", code, root), "-o", "-"],
                cwd=root,
                capture_output=True,
                timeout=TIMEOUT,
            )
            sending.communicate(timeout=TIMEOUT)
        finally:
            sending.kill()

        if what == folder:
            assert received.returncode and sending.returncode and not received.stdout, received.stderr
        else:
            assert received.returncode == 0 and sending.returncode == 0, received.stderr
            assert received.stdout == source.read_bytes()
    assert not (root / "-").exists()


def doctor_reports(clients):
    healthy = subprocess.run(
        [clients.saltus_command, "doctor", *clients.saltus_options],
        capture_output=True,
        text=True,
        timeout=TIMEOUT,
    )
    assert healthy.returncode == 0, healthy.stderr
    assert "mailbox        reached" in healthy.stdout, healthy.stdout
    assert "transit relay  reached" in healthy.stdout, healthy.stdout

    nowhere = f"127.0.0.1:{free_port()}"
    broken = subprocess.run(
        [clients.saltus_command, "doctor", "--mailbox", f"ws://{nowhere}/v1", "--transit", nowhere],
        capture_output=True,
        text=True,
        timeout=TIMEOUT,
    )
    assert broken.returncode == 0, broken.stderr
    assert "mailbox        cannot reach" in broken.stdout, broken.stdout
    assert "transit relay  cannot reach" in broken.stdout, broken.stdout


def send_by_ticket(clients, root):
    source = root / "by ticket.bin"
    source.write_bytes(os.urandom(300000))
    output = root / "ticketed"
    output.mkdir()
    sending = subprocess.Popen(
        [clients.saltus_command, "send", "--ticket", "--no-relay", str(source)],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
    )

    def receive(ticket):
        return subprocess.run(
            [clients.saltus_command, "receive", ticket, "--yes", "--no-relay", "-o", str(output)],
            capture_output=True,
            text=True,
            timeout=TIMEOUT,
        )

    try:
        ticket = sending.stdout.readline().removeprefix("ticket: ").strip()
        assert ticket.startswith("saltus1"), ticket

        # Characters 50 to 60 fall inside the token.
        position = len("saltus1") + 50
        other = "A" if ticket[position] != "A" else "B"
        guessed = receive(ticket[:position] + other + ticket[position + 1 :])
        assert guessed.returncode and not list(output.iterdir()), guessed.stderr

        received = receive(ticket)
        assert received.returncode == 0, received.stderr
        sending.communicate(timeout=TIMEOUT)
        assert sending.returncode == 0
    finally:
        sending.kill()
    assert filecmp.cmp(source, output / source.name, shallow=False)


def make_inputs(root):
    big = root / "big file ç.bin"
    big.write_bytes(os.urandom(3 * 1024 * 1024 + 7))
    empty = root / "empty"
    empty.write_bytes(b"")
    folder = root / "album"
    (folder / "inner").mkdir(parents=True)
    (folder / "a.txt").write_text("saltus\n" * 1000)
    (folder / "inner" / "b.bin").write_bytes(os.urandom(70000))
    return big, empty, folder


def assert_same_tree(expected, actual):
    comparison = filecmp.dircmp(expected, actual, shallow=False)
    differences = comparison.left_only + comparison.right_only + comparison.diff_files
    if differences:
        raise AssertionError(f"{actual} differs: {differences}")
    for name in comparison.common_dirs:
        assert_same_tree(expected / name, actual / name)


def run_cases(clients, root):
    big, empty, folder = make_inputs(root)
    pairs = [("saltus", "wormhole"), ("wormhole", "saltus"), ("saltus", "saltus")]

    for sender, receiver in pairs:
        name = f"{sender} -> {receiver}"
        output = root / name
        output.mkdir()

        message = transfer(clients, sender, receiver, "olá from the test", output, text=True)
        assert "olá from the test" in message, message
        print(f"ok  {name}: text")

        for source in (big, empty):
            transfer(clients, sender, receiver, str(source), output)
            assert filecmp.cmp(source, output / source.name, shallow=False), source.name
        print(f"ok  {name}: files")

        transfer(clients, sender, receiver, str(folder), output)
        assert_same_tree(folder, output / folder.name)
        leftovers = list(output.glob(".saltus-*"))
        assert not leftovers, leftovers
        print(f"ok  {name}: folder")

    resume_and_reuse(clients, root)

    decline_before_connecting(clients, root)
    print("ok  saltus -> saltus: declining connects nothing")

    several_paths(clients, root)
    print("ok  several paths in one send")

    code_or_nearby(clients, root)
    print("ok  the code and a nearby device race to accept")

    receive_from_either(clients, root)
    print("ok  receive takes a typed code or a nearby offer, which --yes does not accept")

    pair_and_send(clients, root)
    print("ok  paired contacts send to each other without a code")

    stream_from_stdin(clients, root)
    print("ok  standard input streams to saltus and arrives as a file at wormhole")

    receive_into_pipe(clients, root)
    print("ok  a single file goes to a pipe and a folder is refused")

    doctor_reports(clients)
    print("ok  doctor tells a reachable server from a dead one")

    send_by_ticket(clients, root)
    print("ok  a ticket serves only whoever has all of it")

    compare_verifiers(clients, root)
    print("ok  verifiers match and can stop a transfer")

    for receiver in ("saltus", "wormhole"):
        reject_wrong_code(clients, receiver, root)
        print(f"ok  saltus -> {receiver}: wrong code refused")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--saltus", type=Path, default=Path("zig-out/bin/saltus"))
    parser.add_argument("--wormhole", default=shutil.which("wormhole"))
    parser.add_argument("--twist", default=shutil.which("twist"))
    arguments = parser.parse_args()

    mailbox_port, relay_port = free_port(), free_port()
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        os.environ["XDG_STATE_HOME"] = str(root / "state")
        servers = [
            [
                "wormhole-mailbox",
                f"--port=tcp:{mailbox_port}:interface=127.0.0.1",
                f"--channel-db={root / 'relay.sqlite'}",
            ],
            ["transitrelay", f"--port=tcp:{relay_port}:interface=127.0.0.1"],
        ]
        running = []
        try:
            for server in servers:
                running.append(
                    subprocess.Popen(
                        [arguments.twist, *server],
                        cwd=root,
                        stdout=subprocess.DEVNULL,
                    )
                )
            wait_for(mailbox_port)
            wait_for(relay_port)
            run_cases(Clients(arguments, mailbox_port, relay_port), root)
        finally:
            for process in running:
                process.terminate()
                process.wait()


if __name__ == "__main__":
    main()

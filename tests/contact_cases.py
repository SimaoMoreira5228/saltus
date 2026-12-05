"""Transfers that need no code: paired contacts and tickets."""

import filecmp
import os
import re
import subprocess

from harness import TIMEOUT, Terminal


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
        receiving = Terminal(
            [clients.saltus_command, "receive", "--no-relay", "--output", str(output), *mailbox],
            environments["laptop"],
        )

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

    receive_unattended(clients, root, saltus, source)


def receive_unattended(clients, root, saltus, source):
    output = root / "inbox"

    def configure(*arguments):
        command = saltus("laptop", "contacts", *arguments)
        listed, errors = command.communicate(timeout=TIMEOUT)
        assert command.returncode == 0, errors
        return listed

    def deliver(taken):
        sending = saltus("desk", "send", "--to", "laptop", "--no-relay", str(source))
        try:
            _, errors = sending.communicate(timeout=TIMEOUT)
        finally:
            sending.kill()
        assert (sending.returncode == 0) == taken, errors
        assert (output / source.name).exists() == taken, errors

    inbox = saltus("laptop", "inbox", "--no-relay", "--replace", "-o", str(output))
    try:
        deliver(taken=False)

        configure("allow", "desk", "100KB")
        assert "accepts up to" in configure()
        deliver(taken=False)

        configure("allow", "desk", "1MiB")
        deliver(taken=True)
        assert filecmp.cmp(source, output / source.name, shallow=False)

        second = saltus("laptop", "inbox", "--no-relay", "-o", str(output))
        try:
            _, errors = second.communicate(timeout=TIMEOUT)
        finally:
            second.kill()
        assert second.returncode and "already" in errors, errors

        (output / source.name).unlink()
        grown = root / "grown.bin"
        original = os.urandom(8 * 1024 * 1024)
        configure("allow", "desk")
        for data in (original, b"inserted in front" + original):
            grown.write_bytes(data)
            sending = saltus("desk", "send", "--to", "laptop", "--no-relay", str(grown))
            try:
                _, errors = sending.communicate(timeout=TIMEOUT)
            finally:
                sending.kill()
            assert sending.returncode == 0, errors
            assert filecmp.cmp(grown, output / grown.name, shallow=False)

        configure("rm", "desk")
        deliver(taken=False)
        assert inbox.poll() is None
    finally:
        inbox.kill()
        _, log = inbox.communicate()

    # Fixed chunks would all have shifted, leaving nothing of the first send to reuse.
    reused = re.findall(r"received \S+, ([\d.]+)MiB already here", log)
    assert reused and float(reused[-1]) > 3, log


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

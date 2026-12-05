#!/usr/bin/env python3
"""Transfers over the LocalSend protocol: saltus to saltus, and a hostile sender.

Needs only a built saltus; run it where nothing else is accepting transfers.
"""

import argparse
import filecmp
import http.client
import json
import os
import ssl
import subprocess
import tempfile
from pathlib import Path

TIMEOUT = 60


class Receiver:
    def __init__(self, saltus, output, *options):
        self.process = subprocess.Popen(
            [saltus, "receive", "--nearby", "--yes", "--output", str(output), *options],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        ready = self.process.stderr.readline()
        if "on port" not in ready:
            self.process.kill()
            raise AssertionError(ready + self.process.communicate()[1])
        self.port = int(ready.split()[-1])

    def finish(self, fails=False):
        try:
            out, err = self.process.communicate(timeout=TIMEOUT)
        finally:
            self.process.kill()
        assert bool(self.process.returncode) == fails, out + err
        return out


def send(saltus, receiver, *what, fails=False):
    sent = subprocess.run(
        [saltus, "send", "--to", f"127.0.0.1:{receiver.port}", *what],
        capture_output=True,
        text=True,
        timeout=TIMEOUT,
    )
    assert bool(sent.returncode) == fails, sent.stdout + sent.stderr
    return sent.stderr


def post(port, route, body):
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    connection = http.client.HTTPSConnection("127.0.0.1", port, context=context, timeout=TIMEOUT)
    try:
        connection.request("POST", f"/api/localsend/v2/{route}", body)
        response = connection.getresponse()
        return response.status, response.read()
    finally:
        connection.close()


def offer(port, name, size, **extra):
    file = {"id": "f", "fileName": name, "size": size, "fileType": "application/octet-stream"}
    file.update(extra)
    request = {"info": {"alias": "stranger"}, "files": {"f": file}}
    status, body = post(port, "prepare-upload", json.dumps(request))
    assert status == 200, (status, body)
    accepted = json.loads(body)
    return f"upload?sessionId={accepted['sessionId']}&fileId=f&token={accepted['files']['f']}"


def files_and_folders(saltus, root):
    source = root / "source"
    (source / "album" / "inner").mkdir(parents=True)
    (source / "album" / "inner" / "b.bin").write_bytes(os.urandom(70000))
    (source / "big ç.bin").write_bytes(os.urandom(3 * 1024 * 1024 + 7))
    (source / "empty").write_bytes(b"")
    output = root / "files"

    receiver = Receiver(saltus, output)
    send(saltus, receiver, *[str(path) for path in source.iterdir()])
    receiver.finish()

    for path in source.rglob("*"):
        if path.is_file():
            assert filecmp.cmp(path, output / path.relative_to(source), shallow=False), path

    receiver = Receiver(saltus, output)
    (source / "empty").write_bytes(b"different")
    send(saltus, receiver, str(source / "empty"), fails=True)
    receiver.finish(fails=True)
    assert (output / "empty").read_bytes() == b""


def text(saltus, root):
    receiver = Receiver(saltus, root / "text")
    send(saltus, receiver, "--text", "olá from the test")
    assert "olá from the test" in receiver.finish()


def hostile_sender(saltus, root):
    for name in ("../escaped", "/tmp/escaped", "a/../../escaped"):
        output = root / "hostile" / "inside"
        receiver = Receiver(saltus, output)
        status, _ = post(receiver.port, offer(receiver.port, name, 4), b"evil")
        assert status == 500, (name, status)
        receiver.finish(fails=True)
        assert not list(root.rglob("escaped")), name

    output = root / "corrupted"
    receiver = Receiver(saltus, output)
    route = offer(receiver.port, "file", 4, sha256="0" * 64)
    assert post(receiver.port, route, b"data")[0] == 422
    receiver.finish(fails=True)
    assert not (output / "file").exists()

    output = root / "strict"
    receiver = Receiver(saltus, output)
    route = offer(receiver.port, "file", 4)
    assert post(receiver.port, route[:-1] + "!", b"data")[0] == 403
    assert post(receiver.port, route, b"too long")[0] == 400
    assert post(receiver.port, "prepare-upload", "{}")[0] == 409
    assert post(receiver.port, route, b"data")[0] == 200
    receiver.finish()
    assert (output / "file").read_bytes() == b"data"


def pin(saltus, root):
    output = root / "pinned"
    receiver = Receiver(saltus, output, "--pin", "12 &34")
    message = ("--text", "behind a pin")
    assert "--pin" in send(saltus, receiver, *message, fails=True)
    assert "did not accept" in send(saltus, receiver, *message, "--pin", "1234", fails=True)
    send(saltus, receiver, *message, "--pin", "12 &34")
    assert "behind a pin" in receiver.finish()

    receiver = Receiver(saltus, output, "--pin", "9999")
    for _ in range(3):
        send(saltus, receiver, *message, "--pin", "0000", fails=True)
    assert "too many" in send(saltus, receiver, *message, "--pin", "9999", fails=True)
    receiver.process.kill()
    receiver.process.communicate()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--saltus", type=Path, default=Path("zig-out/bin/saltus"))
    saltus = str(parser.parse_args().saltus.resolve())

    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        for case in (files_and_folders, text, hostile_sender, pin):
            case(saltus, root)
            print(f"ok  {case.__name__.replace('_', ' ')}")


if __name__ == "__main__":
    main()

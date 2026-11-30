#!/usr/bin/env python3
"""Stream stdin prompts to Dog TCP and copy its reply bytes to stdout."""
import argparse
import getpass
import json
import queue
import re
import sys
import threading
import time

from circuits import Component, Event, Timer
from circuits.net.events import connect, write
from circuits.net.sockets import TCPClient


class pump(Event):
    pass


class DogCLI(Component):
    channel = "dog"

    def init(self, args, password):
        self.args = args
        self.auth = (
            "$tcpauth " + json.dumps(args.user, ensure_ascii=False) + " "
            + json.dumps(password, ensure_ascii=False) + "\n"
        ).encode()
        self.inbox = queue.Queue(32)
        self.pending = bytearray()
        self.phase = "HELO"
        self.deadline = time.monotonic() + args.handshake_timeout
        self.eof_at = None
        self.exit_code = 1
        TCPClient(channel=self.channel).register(self)
        Timer(0.05, pump(), self.channel, persist=True).register(self)

    def ready(self, component):
        self.fire(connect(self.args.host, self.args.port))

    def read(self, data):
        if self.phase != "chat":
            self.pending.extend(data)
            while b"\n" in self.pending:
                line, rest = self.pending.split(b"\n", 1)
                self.pending = bytearray(rest)
                if self.phase == "HELO":
                    if line.rstrip(b"\r") != b"HELO":
                        return self.fail("Unexpected Dog greeting")
                    self.phase = "login"
                    self.deadline = time.monotonic() + self.args.handshake_timeout
                    self.fire(write(self.auth))
                    self.auth = b""
                elif (b"TCP authentication successful as " in line
                      or b"has been registered and authenticated." in line):
                    self.phase = "chat"
                    threading.Thread(target=self.read_stdin, daemon=True).start()
                    data = bytes(self.pending)
                    self.pending.clear()
                    break
                else:
                    return self.fail("Dog did not confirm the login")
            else:
                if len(self.pending) > 65536:
                    self.fail("Dog handshake line too long")
                return
        if data:
            sys.stdout.buffer.write(data)
            sys.stdout.buffer.flush()
            if self.eof_at is not None:
                self.eof_at = time.monotonic()

    def read_stdin(self):
        try:
            for line in sys.stdin:
                line = line.rstrip("\r\n")
                if line.strip():
                    self.inbox.put(line)
        finally:
            self.inbox.put(None)

    def pump(self):
        now = time.monotonic()
        if self.phase != "chat":
            if now >= self.deadline:
                self.fail(f"Timed out waiting for {self.phase}")
            return
        for _ in range(32):
            try:
                line = self.inbox.get_nowait()
            except queue.Empty:
                break
            if line is None:
                self.eof_at = now
                break
            if "\r" in line or "\n" in line:
                return self.fail("Prompt contains an embedded line break")
            self.fire(write(("Mira: " + line + "\n").encode()))
        if self.eof_at is not None and now - self.eof_at >= self.args.drain:
            self.exit_code = 0
            self.stop()

    def unreachable(self, *args):
        self.fail("Cannot connect to Dog")

    def error(self, *args):
        self.fail("Dog socket error")

    def disconnected(self):
        if self.eof_at is not None:
            self.exit_code = 0
            self.stop()
        else:
            self.fail(f"Dog disconnected during {self.phase}")

    def fail(self, reason):
        print(reason, file=sys.stderr)
        self.stop()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("user", help="Dog TCP account name")
    parser.add_argument("--host", default="127.0.0.1", choices=["127.0.0.1", "localhost"])
    parser.add_argument("--port", type=int, default=6121)
    parser.add_argument("--handshake-timeout", type=float, default=10)
    parser.add_argument("--drain", type=float, default=10, help="Idle wait in seconds after stdin EOF")
    args = parser.parse_args()
    if not (0 < args.port < 65536 and 0 < args.handshake_timeout < float("inf")
            and 0 < args.drain < float("inf")):
        parser.error("port and timeouts must be in range")
    if not re.fullmatch(r"[^\s\x00-\x1f]+", args.user):
        parser.error("invalid account name")
    # Refuse getpass's stdin fallback when no terminal is available.
    import warnings
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        try:
            password = getpass.getpass("Dog TCP password: ")
        except (getpass.GetPassWarning, EOFError):
            parser.exit(1, "A terminal is required for password entry.\n")
    if not password.isprintable():
        parser.error("password must be nonempty and printable")
    client = DogCLI(args, password)
    del password
    client.run()
    return client.exit_code


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Stream stdin prompts to Dog TCP and copy its reply bytes to stdout."""
import argparse
import getpass
import json
import re
import sys
import time

from circuits import Component, Event, Timer, handler
from circuits.io import File
from circuits.net.events import connect, write
from circuits.net.sockets import TCPClient


class handshake_timeout(Event):
    pass


class drain_timeout(Event):
    pass


class DogCLI(Component):
    channel = "dog"

    def init(self, args, password):
        self.args = args
        self.auth = (
            "$tcpauth " + json.dumps(args.user, ensure_ascii=False) + " "
            + json.dumps(password, ensure_ascii=False) + "\n"
        ).encode()
        self.pending = bytearray()
        self.stdin_pending = bytearray()
        self.phase = "HELO"
        self.drain_deadline = None
        self.exit_code = 1
        TCPClient(channel=self.channel).register(self)

    def ready(self, component):
        self.arm_handshake_timeout()
        self.fire(connect(self.args.host, self.args.port))

    def arm_handshake_timeout(self):
        Timer(self.args.handshake_timeout, handshake_timeout(self.phase), self.channel).register(self)

    def handshake_timeout(self, phase):
        if self.phase == phase:
            self.fail(f"Timed out waiting for {phase}")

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
                    self.arm_handshake_timeout()
                    self.fire(write(self.auth))
                    self.auth = b""
                    continue
                if self.phase == "login":
                    if not (b"TCP authentication successful as " in line
                            or b"has been registered and authenticated." in line):
                        return self.fail("Dog did not confirm the login")
                    if self.args.enable_mira:
                        self.phase = "Mira forwarding confirmation"
                        self.arm_handshake_timeout()
                        self.fire(write(b"$mira 1\n"))
                        continue
                elif not line.rstrip(b"\r").endswith(b"Mira is now enabled in this channel."):
                    return self.fail("Dog did not confirm Mira forwarding")
                self.phase = "chat"
                File(sys.stdin, channel="stdin").register(self)
                data = bytes(self.pending)
                self.pending.clear()
                break
            else:
                if len(self.pending) > 65536:
                    self.fail("Dog handshake line too long")
                return
        if data:
            sys.stdout.buffer.write(data)
            sys.stdout.buffer.flush()
            if self.drain_deadline is not None:
                self.drain_deadline = time.monotonic() + self.args.drain

    @handler("read", channel="stdin")
    def stdin_read(self, data):
        self.stdin_pending.extend(data)
        lines = self.stdin_pending.split(b"\n")
        self.stdin_pending = lines.pop()
        for line in lines:
            if not self.send_prompt(line):
                return

    def send_prompt(self, line):
        if line.endswith(b"\r"):
            line = line[:-1]
        if b"\r" in line:
            self.fail("Prompt contains an embedded line break")
            return False
        if line.strip():
            self.fire(write(b"Mira: " + bytes(line) + b"\n"))
        return True

    @handler("eof", channel="stdin")
    def stdin_eof(self):
        if not self.send_prompt(self.stdin_pending):
            return
        self.stdin_pending.clear()
        self.drain_deadline = time.monotonic() + self.args.drain
        Timer(self.args.drain, drain_timeout(), self.channel).register(self)

    @handler("error", channel="stdin")
    def stdin_error(self, *args):
        self.fail("Cannot read stdin")

    def drain_timeout(self):
        remaining = self.drain_deadline - time.monotonic()
        if remaining > 0:
            Timer(remaining, drain_timeout(), self.channel).register(self)
        else:
            self.exit_code = 0
            self.stop()

    def unreachable(self, *args):
        self.fail("Cannot connect to Dog")

    def error(self, *args):
        self.fail("Dog socket error")

    def disconnected(self):
        if self.drain_deadline is not None:
            self.exit_code = 0
            self.stop()
        else:
            self.fail(f"Dog disconnected during {self.phase}")

    def fail(self, reason):
        self.exit_code = 1
        print(reason, file=sys.stderr)
        self.stop()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("user", help="Dog TCP account name")
    parser.add_argument("--host", default="127.0.0.1", choices=["127.0.0.1", "localhost"])
    parser.add_argument("--port", type=int, default=6121)
    parser.add_argument("--handshake-timeout", type=float, default=10)
    parser.add_argument("--enable-mira", action="store_true",
                        help="After login, enable and save Mira forwarding for this TCP channel")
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

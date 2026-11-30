#!/usr/bin/env python3
"""Stream stdin prompts to Dog TCP and print reply text to stdout."""
import argparse
import getpass
import json
import re
import sys
import time
import warnings
from dataclasses import dataclass

from circuits import Component, Debugger, Event, Timer, handler
from circuits.io import File
from circuits.net.events import connect, write
from circuits.net.sockets import TCPClient


REPLY_HEADER = re.compile(
    rb"(#[^\s]+) ([^\r\n]+?)\{([0-9]+)-([^{}\r\n]+)\}  ([\s\S]*)"
)
ORIGIN = re.compile(rb"(.+)\{([^{}\r\n]+)\}")
MAX_REPLY_BYTES = 1024 * 1024
LOOPBACK_HOSTS = ("127.0.0.1", "localhost")
MOGWAI_HOST = "mogwai.mira-gpt.org"


@dataclass(frozen=True)
class Reply:
    destination: str
    sender: str
    origin: str | None
    server_id: int
    server: str
    text: bytes


def parse_reply(record):
    """Parse a record without its trailing CRLF, or return None for plain text."""
    match = REPLY_HEADER.fullmatch(record)
    if not match:
        return None
    destination, sender, server_id, server, text = match.groups()
    origin = ORIGIN.fullmatch(sender)
    try:
        return Reply(
            destination.decode(), (origin[1] if origin else sender).decode(),
            origin[2].decode() if origin else None, int(server_id), server.decode(), text,
        )
    except ValueError:
        return None


def print_bytes(data):
    sys.stdout.buffer.write(data)
    sys.stdout.buffer.flush()


class EventTrace:
    """Debugger sink: emit only the event name, never arguments or payloads."""
    def write(self, text):
        if match := re.match(r"^<([a-zA-Z_][a-zA-Z_0-9]*)\[", text):
            print(f"circuits: {match[1]}", file=sys.stderr, flush=True)

    def flush(self):
        pass


class dog_reply(Event):
    """A parsed reply, dispatched on the destination named in the wire header."""


class dog_raw(Event):
    """Unframed output for stdout only, with no inferred destination."""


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
        self.reply_pending = bytearray()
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
                    registered = line.rstrip(b"\r").endswith(b"has been registered and authenticated.")
                    if not (registered or b"TCP authentication successful as " in line):
                        return self.fail("Dog did not confirm the login")
                    if self.args.register:
                        if not registered:
                            return self.fail("Dog authenticated an existing account; no new account was registered")
                        self.phase = "registered"
                        self.exit_code = 0
                        print("Dog confirmed registration.", file=sys.stderr)
                        self.stop()
                        return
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
            if self.drain_deadline is not None:
                self.drain_deadline = time.monotonic() + self.args.drain
            self.reply_pending.extend(data)
            records = self.reply_pending.split(b"\r\n")
            self.reply_pending = records.pop()
            for record in records:
                if len(record) > MAX_REPLY_BYTES:
                    return self.fail("Dog reply exceeded the size limit")
                if reply := parse_reply(record):
                    self.fire(dog_reply(reply), reply.destination)
                else:
                    self.fire(dog_raw(record + b"\r\n"))
            if len(self.reply_pending) > MAX_REPLY_BYTES:
                self.fail("Dog reply exceeded the size limit")

    @handler("dog_reply", channel="*")
    def print_reply(self, reply):
        print_bytes(reply.text + b"\r\n")

    def dog_raw(self, data):
        print_bytes(data)

    def flush_reply_tail(self):
        if self.reply_pending:
            self.fire(dog_raw(bytes(self.reply_pending)))
            self.reply_pending.clear()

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
            prefix = b"" if line.startswith(b"$") else b"Mira: "
            self.fire(write(prefix + bytes(line) + b"\n"))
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
            self.flush_reply_tail()
            self.exit_code = 0
            self.stop()

    def unreachable(self, *args):
        self.fail("Cannot connect to Dog")

    def error(self, *args):
        self.fail("Dog socket error")

    def disconnected(self):
        self.flush_reply_tail()
        if self.phase == "registered" or self.drain_deadline is not None:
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
    parser.add_argument("--host", default="127.0.0.1", choices=(*LOOPBACK_HOSTS, MOGWAI_HOST))
    parser.add_argument("--allow-plaintext-remote", action="store_true",
                        help="Allow unencrypted credentials to be sent to a remote Dog")
    parser.add_argument("--port", type=int, default=6121)
    parser.add_argument("--handshake-timeout", type=float, default=10)
    parser.add_argument("--debug", action="store_true", help="Trace circuits event names on stderr")
    parser.add_argument("--password", help="Dog TCP password (unsafe in argv; prompts if omitted)")
    parser.add_argument("--register", action="store_true", help="Register one new account and exit")
    parser.add_argument("--drain", type=float, default=10, help="Idle wait in seconds after stdin EOF")
    args = parser.parse_args()
    if not (0 < args.port < 65536 and 0 < args.handshake_timeout < float("inf")
            and 0 < args.drain < float("inf")):
        parser.error("port and timeouts must be in range")
    if not re.fullmatch(r"[^\s\x00-\x1f]+", args.user):
        parser.error("invalid account name")
    if args.host not in LOOPBACK_HOSTS:
        if not args.allow_plaintext_remote:
            parser.error("remote Dog is plaintext; use a tunnel or explicitly allow plaintext")
        print("Warning: password and prompts will be sent unencrypted.", file=sys.stderr)
    password = args.password
    del args.password
    if password is None:
        # Refuse getpass's stdin fallback when no terminal is available.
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
    if args.debug:
        Debugger(errors=False, file=EventTrace()).register(client)
    client.run()
    return client.exit_code


if __name__ == "__main__":
    sys.exit(main())

# Dog TCP CLI

A small [circuits](https://github.com/circuits/circuits) client for Dog's
plain TCP connector. It sends each nonblank stdin line as a Mira chat
prompt and prints reply text to stdout. The password prompt and
diagnostics go to the terminal or stderr.
Stdin and the socket use separate circuits event channels; the client
does not poll stdin on a timer. Prompt text should be UTF-8.

```sh
python3 -m pip install circuits==3.2.5
python3 dog_tcp.py NEW_DOG_ACCOUNT --register
python3 dog_tcp.py YOUR_DOG_ACCOUNT
python3 dog_tcp.py YOUR_DOG_ACCOUNT --debug
python3 dog_tcp.py YOUR_DOG_ACCOUNT --drain 30 < prompts.txt > replies.txt
```

The default connection is loopback. For a remote Dog, prefer an encrypted
tunnel you are authorized to use and set `--port` to its local forwarded
port. The allowlisted `--host mogwai.mira-gpt.org` requires the explicit
`--allow-plaintext-remote` flag. That mode sends passwords and prompts
unencrypted; do not use it over untrusted networks.
Use your own Dog TCP account; the server can register an unknown name.

Use the one-shot registration mode for a new account. It uses Dog's
existing authentication command, waits for confirmation that a new
account was registered, and exits without enabling forwarding or reading
stdin. Authentication of an existing account does not count as a new
registration. Dog may also register an unknown name on a normal login;
the flag changes the client's behavior, not the server protocol.

The client prompts for the password by default. `--password` can accept
it as an argument for scripts, but may expose it in the process list and
shell history. `--debug` uses circuits' Debugger to print event names to
stderr without arguments, passwords, or message bodies.

After Dog confirms login, the client sends `$mira 1` on the same socket.
This saves Mira forwarding for that TCP channel. The client waits for
Dog's English confirmation before reading stdin.
Lines starting with `$` are sent as Dog commands without the `Mira:` prefix.
Ordinary lines still go to Mira. Dog checks command permissions against the
logged-in account.

Parsed replies emit a `dog_reply` event on the destination from the Dog
header (for example `#tester` or `#-`). The event carries a `Reply` with
destination, sender, origin server, delivery server ID and name, and text
bytes. A wildcard listener prints the text; unmatched records go to
stdout without a destination. This only handles data received on the
logged-in socket. It does not subscribe to other Dog channels.

Ctrl+C exits; on stdin EOF the client waits for a quiet interval
(`--drain`, default 10 seconds) before exiting. This is not a request
deadline. Dog's plain chat output has no request IDs, and an embedded
CRLF is indistinguishable from a record separator. Do not use these
events to route replies across users.
Whether Dog forwards prompts to an AI and replies on this socket depends
on the server; a successful login does not guarantee an AI response.

Run `python3 -B -m unittest -v` for the local socket tests. They do not
connect to a real Dog or need an account.

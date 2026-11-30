# Dog TCP CLI

A small [circuits](https://github.com/circuits/circuits) client for Dog's
plain TCP connector. It sends each nonblank stdin line as a Mira chat
prompt and copies the reply stream to stdout. The password prompt and
diagnostics go to the terminal or stderr.
Stdin and the socket use separate circuits event channels; the client
does not poll stdin on a timer. Prompt text should be UTF-8.

```sh
python3 -m pip install circuits==3.2.5
python3 dog_tcp.py YOUR_DOG_ACCOUNT
python3 dog_tcp.py YOUR_DOG_ACCOUNT --enable-mira
python3 dog_tcp.py YOUR_DOG_ACCOUNT --drain 30 < prompts.txt > replies.txt
```

The client only connects to loopback. For a remote Dog, first use an
encrypted tunnel you are authorized to use and set `--port` to its local
forwarded port. Do not send credentials to a public plaintext port.
Use your own Dog TCP account; the server can register an unknown name.

The client waits for Dog's English login confirmation before forwarding
stdin. If Mira forwarding is off for your TCP channel, use
`--enable-mira` to send `$mira 1` on the same socket after login.
This saves the channel setting on Dog. The client waits for Dog's English
confirmation before reading stdin. Without the flag it leaves the setting
unchanged.

Ctrl+C exits; on stdin EOF the client waits for a quiet interval
(`--drain`, default 10 seconds) before exiting. This is not a request
deadline: Dog's plain chat output has no request IDs, and a response can
have multiple lines. Do not use this to route replies across users.
Whether Dog forwards prompts to an AI and replies on this socket depends
on the server; a successful login does not guarantee an AI response.

Run `python3 -B -m unittest -v` for the local socket tests. They do not
connect to a real Dog or need an account.

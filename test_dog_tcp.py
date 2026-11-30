import queue
import select
import socket
import subprocess
import sys
import tempfile
import threading
import unittest

from dog_tcp import parse_reply


class WireTest(unittest.TestCase):
    def run_mock(self, server, prompts=b"Hello\nAgain\n", redirected=False, debug=False, register=False):
        events = queue.Queue()
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            listener.settimeout(4)
            port = listener.getsockname()[1]

            def serve():
                try:
                    conn, _ = listener.accept()
                    with conn:
                        conn.settimeout(3)
                        server(conn)
                except Exception as exc:
                    events.put(exc)

            thread = threading.Thread(target=serve, daemon=True)
            thread.start()
            command = [
                sys.executable, "-B", "dog_tcp.py", "tester", "--port", str(port),
                "--handshake-timeout", "1", "--drain", ".15", "--password", "fake-test-secret",
            ]
            if debug:
                command.append("--debug")
            if register:
                command.append("--register")
            with tempfile.TemporaryFile() as document:
                if redirected:
                    document.write(prompts)
                    document.seek(0)
                    result = subprocess.run(command, stdin=document, capture_output=True, timeout=6)
                else:
                    result = subprocess.run(command, input=prompts, capture_output=True, timeout=6)
            thread.join(4)
            self.assertFalse(thread.is_alive(), "mock server did not finish")
            if not events.empty():
                raise events.get_nowait()
            return result

    def test_fragmented_handshake_and_multiple_prompts(self):
        def server(conn):
            conn.sendall(b"HE")
            conn.sendall(b"LO\r\n")
            with conn.makefile("rb") as reader:
                self.assertEqual(reader.readline(), b'$tcpauth "tester" "fake-test-secret"\n')
                conn.sendall(b"#tester TCP authentication suc")
                conn.sendall(b"cessful as tester.\r\n")
                self.assertEqual(reader.readline(), b"$mira 1\n")
                conn.sendall(b"Mira is now enabled in this channel.\r\n")
                self.assertEqual(reader.readline(), b"Mira: Hello\n")
                self.assertEqual(reader.readline(), b"$ping\n")
                self.assertEqual(reader.readline(), b"Mira: Again\n")
                conn.sendall(b"#tester Mira{tcp}{8-tcp}  first line\nseco")
                conn.sendall(b"nd line\r\nunframed\r\n#- Mira{tcp}{8-tcp}  next reply\r\n")
                self.assertEqual(reader.read(), b"")

        result = self.run_mock(server, prompts=b"Hello\n$ping\nAgain\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, b"first line\nsecond line\r\nunframed\r\nnext reply\r\n")

    def test_login_rejection_never_sends_prompt(self):
        def server(conn):
            conn.sendall(b"HELO\r\n")
            with conn.makefile("rb") as reader:
                self.assertEqual(reader.readline(), b'$tcpauth "tester" "fake-test-secret"\n')
                conn.sendall(b"Login failed\r\n")
                self.assertEqual(reader.read(), b"")

        result = self.run_mock(server)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, b"")
        self.assertIn(b"did not confirm the login", result.stderr)

    def test_redirected_file_without_final_newline(self):
        def server(conn):
            conn.sendall(b"HELO\r\n")
            with conn.makefile("rb") as reader:
                self.assertEqual(reader.readline(), b'$tcpauth "tester" "fake-test-secret"\n')
                conn.sendall(b"TCP authentication successful as tester.\r\n")
                self.assertEqual(reader.readline(), b"$mira 1\n")
                conn.sendall(b"Mira is now enabled in this channel.\r\n")
                self.assertEqual(reader.readline(), b"Mira: First\n")
                self.assertEqual(reader.readline(), b"Mira: Final\n")
                conn.sendall(b"done\r\n")
                self.assertEqual(reader.read(), b"")

        result = self.run_mock(server, prompts=b"First\r\n\nFinal", redirected=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, b"done\r\n")

    def test_timeout_waiting_for_greeting(self):
        def server(conn):
            self.assertEqual(conn.recv(1), b"")

        result = self.run_mock(server)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, b"")
        self.assertIn(b"Timed out waiting for HELO", result.stderr)

    def test_enable_mira_waits_for_confirmation_before_reading_stdin(self):
        def server(conn):
            conn.sendall(b"HELO\r\n")
            with conn.makefile("rb", buffering=0) as reader:
                self.assertEqual(reader.readline(), b'$tcpauth "tester" "fake-test-secret"\n')
                conn.sendall(b"TCP authentication successful as tester.\r\n")
                self.assertEqual(reader.readline(), b"$mira 1\n")
                self.assertFalse(select.select([conn], [], [], .1)[0], "prompt sent too soon")
                conn.sendall(b"#tester  Mira is now enabled in this channel.\r\n")
                self.assertEqual(reader.readline(), b"Mira: Hello\n")
                conn.sendall(b"#tester Mira{tcp}{8-tcp}  Hello again\r\n")
                self.assertEqual(reader.read(), b"")

        result = self.run_mock(server, prompts=b"Hello\n", debug=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, b"Hello again\r\n")
        self.assertIn(b"circuits: dog_reply", result.stderr)
        self.assertNotIn(b"fake-test-secret", result.stderr)
        self.assertNotIn(b"Hello again", result.stderr)

    def test_enable_mira_rejection_never_sends_prompt(self):
        def server(conn):
            conn.sendall(b"HELO\r\n")
            with conn.makefile("rb") as reader:
                self.assertEqual(reader.readline(), b'$tcpauth "tester" "fake-test-secret"\n')
                conn.sendall(b"TCP authentication successful as tester.\r\n")
                self.assertEqual(reader.readline(), b"$mira 1\n")
                conn.sendall(b"Permission denied\r\n")
                self.assertEqual(reader.read(), b"")

        result = self.run_mock(server)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, b"")
        self.assertIn(b"did not confirm Mira forwarding", result.stderr)

    def test_parser_keeps_destination_and_sender_metadata(self):
        reply = parse_reply("#tester Mіra Duck{irc}{8-tcp}  hallo 🦆".encode())
        self.assertEqual((reply.destination, reply.sender, reply.origin, reply.server_id, reply.server),
                         ("#tester", "Mіra Duck", "irc", 8, "tcp"))
        self.assertEqual(reply.text, "hallo 🦆".encode())
        self.assertIsNone(parse_reply(b"ordinary unframed line"))

    def test_remote_requires_plaintext_opt_in(self):
        result = subprocess.run(
            [sys.executable, "-B", "dog_tcp.py", "tester", "--host", "mogwai.mira-gpt.org"],
            capture_output=True, timeout=3,
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn(b"remote Dog is plaintext", result.stderr)

    def test_registration_exits_without_enabling_forwarding_or_sending_prompts(self):
        def server(conn):
            conn.sendall(b"HELO\r\n")
            with conn.makefile("rb") as reader:
                self.assertEqual(reader.readline(), b'$tcpauth "tester" "fake-test-secret"\n')
                conn.sendall(b"#tester  TCP user tester has been registered and authenticated.\r\n")
                self.assertEqual(reader.read(), b"")

        result = self.run_mock(server, register=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, b"")
        self.assertIn(b"Dog confirmed registration.", result.stderr)

    def test_registration_does_not_count_an_existing_account_as_new(self):
        def server(conn):
            conn.sendall(b"HELO\r\n")
            with conn.makefile("rb") as reader:
                self.assertEqual(reader.readline(), b'$tcpauth "tester" "fake-test-secret"\n')
                conn.sendall(b"TCP authentication successful as tester.\r\n")
                self.assertEqual(reader.read(), b"")

        result = self.run_mock(server, register=True)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, b"")
        self.assertIn(b"no new account was registered", result.stderr)


if __name__ == "__main__":
    unittest.main()

import queue
import select
import socket
import subprocess
import sys
import tempfile
import threading
import unittest


class WireTest(unittest.TestCase):
    def run_mock(self, server, prompts=b"Hello\nAgain\n", redirected=False, enable_mira=False):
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
            code = (
                "from types import SimpleNamespace as NS; from dog_tcp import DogCLI; "
                f"app=DogCLI(NS(user='tester',host='127.0.0.1',port={port},"
                f"handshake_timeout=1,drain=.15,enable_mira={enable_mira!r}),'fake'); app.run(); "
                "raise SystemExit(app.exit_code)"
            )
            command = [sys.executable, "-B", "-c", code]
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
                self.assertEqual(reader.readline(), b'$tcpauth "tester" "fake"\n')
                conn.sendall(b"#tester TCP authentication suc")
                conn.sendall(b"cessful as tester.\r\n")
                self.assertEqual(reader.readline(), b"Mira: Hello\n")
                self.assertEqual(reader.readline(), b"Mira: Again\n")
                conn.sendall(b"first line\nsecond line\r\nnext reply\r\n")
                self.assertEqual(reader.read(), b"")

        result = self.run_mock(server)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, b"first line\nsecond line\r\nnext reply\r\n")

    def test_login_rejection_never_sends_prompt(self):
        def server(conn):
            conn.sendall(b"HELO\r\n")
            with conn.makefile("rb") as reader:
                self.assertEqual(reader.readline(), b'$tcpauth "tester" "fake"\n')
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
                self.assertEqual(reader.readline(), b'$tcpauth "tester" "fake"\n')
                conn.sendall(b"TCP authentication successful as tester.\r\n")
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
                self.assertEqual(reader.readline(), b'$tcpauth "tester" "fake"\n')
                conn.sendall(b"TCP authentication successful as tester.\r\n")
                self.assertEqual(reader.readline(), b"$mira 1\n")
                self.assertFalse(select.select([conn], [], [], .1)[0], "prompt sent too soon")
                conn.sendall(b"#tester  Mira is now enabled in this channel.\r\n")
                self.assertEqual(reader.readline(), b"Mira: Hello\n")
                conn.sendall(b"Hello again\r\n")
                self.assertEqual(reader.read(), b"")

        result = self.run_mock(server, prompts=b"Hello\n", enable_mira=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, b"Hello again\r\n")

    def test_enable_mira_rejection_never_sends_prompt(self):
        def server(conn):
            conn.sendall(b"HELO\r\n")
            with conn.makefile("rb") as reader:
                self.assertEqual(reader.readline(), b'$tcpauth "tester" "fake"\n')
                conn.sendall(b"TCP authentication successful as tester.\r\n")
                self.assertEqual(reader.readline(), b"$mira 1\n")
                conn.sendall(b"Permission denied\r\n")
                self.assertEqual(reader.read(), b"")

        result = self.run_mock(server, enable_mira=True)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, b"")
        self.assertIn(b"did not confirm Mira forwarding", result.stderr)


if __name__ == "__main__":
    unittest.main()

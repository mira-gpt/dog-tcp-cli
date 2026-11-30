import queue
import socket
import subprocess
import sys
import threading
import unittest


class WireTest(unittest.TestCase):
    def run_mock(self, server):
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
                "handshake_timeout=1,drain=.15),'fake'); app.run(); "
                "raise SystemExit(app.exit_code)"
            )
            result = subprocess.run(
                [sys.executable, "-B", "-c", code], input=b"Hello\nAgain\n",
                capture_output=True, timeout=6,
            )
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


if __name__ == "__main__":
    unittest.main()

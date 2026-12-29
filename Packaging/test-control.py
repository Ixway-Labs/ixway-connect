"""Smoke test the development worker on anonymous, parent-owned file descriptors."""

import json
import os
import selectors
import struct
import subprocess
import sys
import time
import unittest
import uuid


def frame(payload):
    return struct.pack(">I", len(payload)) + payload


class Commissioning(unittest.TestCase):
    def setUp(self):
        self.worker = subprocess.Popen(
            [launcher, "--control"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            env={"HOME": os.environ["HOME"], "PATH": "/usr/bin:/bin"},
        )
        self.addCleanup(self.close)

    def close(self):
        with self.worker as child:
            if child.poll() is None:
                child.kill()

    def read(self, size):
        deadline = time.monotonic() + 10
        result = bytearray()
        with selectors.DefaultSelector() as events:
            events.register(self.worker.stdout, selectors.EVENT_READ)
            while len(result) < size:
                self.assertTrue(events.select(max(0, deadline - time.monotonic())))
                data = os.read(self.worker.stdout.fileno(), size - len(result))
                self.assertTrue(data)
                result.extend(data)
        return result

    def request(self, op, accepted=True):
        key = str(uuid.uuid4())
        msg = frame(json.dumps(dict(v=1, id=key, op=op, body={})).encode())
        self.worker.stdin.write(msg[:2])
        self.worker.stdin.flush()
        self.worker.stdin.write(msg[2:])
        self.worker.stdin.flush()
        size, = struct.unpack(">I", self.read(4))
        self.assertTrue(0 < size <= 65536)
        reply = json.loads(self.read(size))
        value = reply.pop("body")
        self.assertEqual(reply, dict(v=1, id=key, ok=accepted))
        return value

    def verify_exit(self, code):
        self.worker.stdin.close()
        self.assertEqual(self.worker.wait(timeout=10), code)
        self.assertEqual(self.worker.stdout.read(), b"")

    def hello(self):
        self.assertEqual(self.request("hello"), dict(version=1, enrollment=True, runtime=False))

    def test_stop(self):
        self.hello()
        self.assertEqual(self.request("stop"), {})
        self.verify_exit(0)

    def test_parent_exits(self):
        self.hello()
        self.verify_exit(0)

    def test_no_deployment(self):
        self.hello()
        self.assertEqual(self.request("apply", accepted=False), {})
        self.verify_exit(74)

    def test_one_session(self):
        self.hello()
        self.assertEqual(self.request("hello", accepted=False), {})
        self.verify_exit(74)

    def test_duplicate(self):
        self.worker.stdin.write(frame(b'{"v":1,"v":1}'))
        self.verify_exit(74)

    def test_truncated(self):
        self.worker.stdin.write(frame(b"{}")[:-1])
        self.verify_exit(74)

    def test_bound(self):
        self.worker.stdin.write(struct.pack(">I", 65537))
        self.verify_exit(74)


if __name__ == "__main__":
    launcher = os.path.abspath(sys.argv.pop(1))
    unittest.main()

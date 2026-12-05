"""Per-operation timings inside a directory, run in the guest by profile.py as the user under the
policy's python copy: `ops.py <root>` prints one JSON line with the median seconds of each call.
Operations: stat of a file (a lookup of each component and a getattr), create, write, close
(flush and release), fsync, readdir, open and read."""
import json
import os
import statistics
import sys
import time

root = sys.argv[1]
count = 20
os.makedirs(root, exist_ok=True)
data = b"x" * 1024
times = {k: [] for k in ("create", "write", "close", "fsync", "stat", "readdir", "open_read")}


def timed(name, call):
    start = time.perf_counter()
    value = call()
    times[name].append(time.perf_counter() - start)
    return value


paths = [os.path.join(root, "f%03d" % i) for i in range(count)]
for path in paths:
    fd = timed("create", lambda: os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644))
    timed("write", lambda: os.write(fd, data))
    timed("close", lambda: os.close(fd))
for path in paths:
    timed("stat", lambda: os.stat(path))
for path in paths[:5]:
    fd = os.open(path, os.O_WRONLY)
    os.write(fd, data)
    timed("fsync", lambda: os.fsync(fd))
    os.close(fd)
for _ in range(5):
    timed("readdir", lambda: os.listdir(root))
for path in paths:
    def read():
        with open(path, "rb") as handle:
            handle.read()
    timed("open_read", read)
print("RESULT " + json.dumps({k: round(statistics.median(v), 6) for k, v in times.items()}))

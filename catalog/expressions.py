"""Search of an expression in a text, with a time limit.

An admin writes the expression, and a server the text: together they can take years, and `re` can
neither be stopped nor share the processor with the other threads. The search runs in another
process, which is killed when it takes too much time. It receives no secret, and has no other use.
"""

import json
import os
import select
import subprocess
import sys
import threading
import time

SECONDS = 2  # for one search, far more than any useful one needs
START_SECONDS = 20
MAX_ANSWER = 1_000_000

_PROGRAM = """
import json, re, resource, sys
print("ready", flush=True)
for line in sys.stdin:
    # If nobody is left to stop it.
    used = resource.getrusage(resource.RUSAGE_SELF)
    limit = int(used.ru_utime + used.ru_stime) + int(sys.argv[1])
    hard = resource.getrlimit(resource.RLIMIT_CPU)[1]
    if hard != resource.RLIM_INFINITY:
        limit = min(limit, hard)
    resource.setrlimit(resource.RLIMIT_CPU, (limit, hard))
    pattern, text = json.loads(line)
    try:
        match = re.search(pattern, text, re.MULTILINE)
        found = match and [match.group(), *match.groups()]
    except (re.error, RecursionError, OverflowError, MemoryError):
        found = False
    print(json.dumps(found), flush=True)
"""


class SearchFailed(Exception):
    """Nothing is known about the text. The message can be displayed."""


_lock, _process = threading.Lock(), None


def search(pattern, text):
    """[whole match, groups…], or None when there is no match."""
    with _lock:  # the time of the others does not count
        process = _running()
        try:
            process.stdin.write(json.dumps([pattern, text]).encode() + b"\n")
            process.stdin.flush()
            answer = _read_line(process, SECONDS)
        except BaseException as error:
            _stop()  # the next search must not read the answer of this one
            if isinstance(error, TimeoutError):
                raise SearchFailed("The expression takes too much time.") from None
            if isinstance(error, OSError):
                raise SearchFailed("The expression could not be searched.") from None
            raise
    found = json.loads(answer)
    if found is False:
        raise SearchFailed("The expression could not be searched.")
    return found


def _running():
    global _process
    if _process and _process.poll() is None:
        return _process
    _stop()
    try:
        _process = subprocess.Popen(  # noqa: S603 - a fixed program, that receives the rest as data
            [sys.executable, "-I", "-S", "-c", _PROGRAM, str(SECONDS + 2)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env={},  # neither the keys nor the password of the database
            cwd="/",
        )
        _read_line(_process, START_SECONDS)
    except OSError:  # a TimeoutError too
        _stop()
        raise SearchFailed("The expression could not be searched.") from None
    return _process


def _read_line(process, seconds):
    end, received = time.monotonic() + seconds, b""
    while not received.endswith(b"\n"):
        left = end - time.monotonic()
        if left <= 0 or not select.select([process.stdout], [], [], left)[0]:
            raise TimeoutError
        part = os.read(process.stdout.fileno(), 65536)
        if not part or len(received) > MAX_ANSWER:
            raise OSError
        received += part
    return received


def _stop():
    global _process
    process, _process = _process, None
    if process:
        process.kill()
        process.wait()
        process.stdout.close()
        try:
            process.stdin.close()
        except OSError:
            pass  # what it did not read


def stop():
    with _lock:
        _stop()


def process_id():
    with _lock:
        return _running().pid

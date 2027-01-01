import logging
import os
import signal
import threading

from django.core.management.base import BaseCommand, CommandError
from django.db import connection

from jobs import services

logger = logging.getLogger(__name__)

# Each thread keeps a database connection: see tests/test_deployment.py.
DEFAULT_THREADS = 8
MAX_THREADS = 50
IDLE_SECONDS = 2
BEAT_SECONDS = 15


def repeat(stop, action, seconds):
    """Call `action` until `stop` is set. Wait after it returns False, or fails."""
    while not stop.is_set():
        try:
            if action():
                continue
        except Exception:
            logger.exception("The worker will try again")
            connection.close()  # it may be the one that failed: the database was restarted
        stop.wait(seconds)
    connection.close()


def number_of_threads(text):
    if not (text.isdecimal() and 1 <= int(text) <= MAX_THREADS):
        raise CommandError(f"WORKER_THREADS must be a number between 1 and {MAX_THREADS}.")
    return int(text)


def at_start():
    services.call_all(services.AT_START)
    connection.close()


def supervise():
    services.beat()
    if lost := services.mark_interrupted():
        logger.warning("Jobs interrupted: %s", lost)
    services.call_all(services.OFTEN)


class Command(BaseCommand):
    help = "Run the queued jobs until the process is stopped."

    def add_arguments(self, parser):
        parser.add_argument("--threads", help="jobs run together; WORKER_THREADS by default")
        parser.add_argument("--check", action="store_true", help="fail if no worker is alive")

    def handle(self, *args, threads, check, **options):
        if check:
            if not services.worker_is_alive():
                raise CommandError("No worker is alive.")
            return
        threads = number_of_threads(
            threads or os.environ.get("WORKER_THREADS") or str(DEFAULT_THREADS)
        )
        stop = threading.Event()
        for name in (signal.SIGTERM, signal.SIGINT):
            signal.signal(name, lambda *_: stop.set())
        workers = [
            threading.Thread(target=repeat, args=(stop, services.run_next, IDLE_SECONDS))
            for _ in range(threads)
        ]
        for worker in workers:
            worker.start()
        # It can be stopped at any time: each step is saved, or not, as a whole.
        starter = threading.Thread(target=at_start, daemon=True)
        starter.start()
        logger.info("Worker started with %s threads", threads)
        repeat(stop, supervise, BEAT_SECONDS)
        logger.info("Worker stopping: the running jobs are finished first")
        for worker in workers:
            worker.join()
        starter.join(timeout=5)

from collections import defaultdict, deque
from threading import Lock
from time import monotonic


class FailedLoginMonitor:
    def __init__(self, limit, window_seconds):
        self.limit = limit
        self.window_seconds = window_seconds
        self._failures = defaultdict(deque)
        self._lock = Lock()

    def record_failure(self, client_key):
        now = monotonic()
        with self._lock:
            if len(self._failures) > 1000:
                for key in [key for key, times in self._failures.items()
                            if not times or now - times[-1] >= self.window_seconds]:
                    del self._failures[key]
            failures = self._recent_failures(client_key, now)
            failures.append(now)
            return len(failures)

    def is_locked(self, client_key):
        with self._lock:
            return len(self._recent_failures(client_key, monotonic())) >= self.limit

    def clear(self, client_key):
        with self._lock:
            self._failures.pop(client_key, None)

    def _recent_failures(self, client_key, now):
        failures = self._failures[client_key]
        while failures and now - failures[0] >= self.window_seconds:
            failures.popleft()
        return failures

from collections import defaultdict, deque
from threading import Lock
from time import monotonic


class RateLimiter:
    def __init__(self, limit, window_seconds):
        self.limit = limit
        self.window_seconds = window_seconds
        self._requests = defaultdict(deque)
        self._lock = Lock()

    def allow(self, client_key):
        now = monotonic()
        with self._lock:
            if len(self._requests) > 1000:
                self._forget_idle(now)
            requests = self._requests[client_key]
            while requests and now - requests[0] >= self.window_seconds:
                requests.popleft()
            if len(requests) >= self.limit:
                return False
            requests.append(now)
            return True

    def _forget_idle(self, now):
        for key in [key for key, times in self._requests.items()
                    if not times or now - times[-1] >= self.window_seconds]:
            del self._requests[key]

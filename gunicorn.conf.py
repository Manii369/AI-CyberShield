import os


workers = int(os.environ.get("GUNICORN_WORKERS", "2"))
timeout = int(os.environ.get("GUNICORN_TIMEOUT_SECONDS", "30"))
graceful_timeout = int(os.environ.get("GUNICORN_GRACEFUL_TIMEOUT_SECONDS", "30"))

if workers < 1 or timeout < 1 or graceful_timeout < 1:
    raise RuntimeError("Gunicorn worker and timeout settings must be positive.")

bind = os.environ.get("GUNICORN_BIND", "127.0.0.1:8000")
worker_class = "sync"
keepalive = 5
max_requests = 1000
max_requests_jitter = 100
preload_app = False
accesslog = None
errorlog = "-"
capture_output = True

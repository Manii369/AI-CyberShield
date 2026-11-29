from ipaddress import ip_address, ip_network


_FORWARDED_HEADERS = (
    "HTTP_FORWARDED",
    "HTTP_X_FORWARDED_FOR",
    "HTTP_X_FORWARDED_HOST",
    "HTTP_X_FORWARDED_PORT",
    "HTTP_X_FORWARDED_PREFIX",
    "HTTP_X_FORWARDED_PROTO",
    "HTTP_X_FORWARDED_SERVER",
)


class TrustedProxyHeadersMiddleware:
    def __init__(self, app, trusted_cidrs):
        self.app = app
        self.trusted_networks = tuple(
            ip_network(cidr, strict=False) if isinstance(cidr, str) else cidr
            for cidr in trusted_cidrs
        )
        if any(network.prefixlen == 0 for network in self.trusted_networks):
            raise ValueError("A default route cannot be trusted as a proxy network.")

    def __call__(self, environ, start_response):
        try:
            remote_address = ip_address(environ.get("REMOTE_ADDR", ""))
        except ValueError:
            remote_address = None
        if remote_address is None or not any(
            remote_address in network for network in self.trusted_networks
        ):
            for header in _FORWARDED_HEADERS:
                environ.pop(header, None)
        return self.app(environ, start_response)

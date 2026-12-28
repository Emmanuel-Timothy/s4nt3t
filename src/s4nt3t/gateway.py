"""The one way out. Every scanner's web traffic passes through this local proxy.

It reads each full request, HTTPS included, and drops anything outside the program's scope
before a connection to the target exists. If it stops, scanners have nowhere to connect.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import secrets
import socket
import threading
import time
from pathlib import Path

from mitmproxy import http, options
from mitmproxy.addons import core, disable_h2c, next_layer, proxyauth, proxyserver, tlsconfig
from mitmproxy.master import Master
from mitmproxy.proxy import server_hooks

from .db import Database, home
from .scope import Scope, normalise_host

_OVERRIDES = ("x-http-method-override", "x-http-method", "x-method-override")


class RateLimit:
    """Spaces requests evenly. There is no burst, so the limit holds over any window."""

    def __init__(self, per_second: float):
        self.gap = 1.0 / per_second
        self.next = 0.0

    async def wait(self) -> None:
        now = time.monotonic()
        slot = max(now, self.next)
        self.next = slot + self.gap
        if slot > now:
            await asyncio.sleep(slot - now)


class Guard:
    def __init__(self, scope: Scope, program: dict, db_path: Path, scan_id: int):
        self.scope = scope
        self.headers = program["headers"]
        self.user_agent = program["user_agent"]
        self.limit = RateLimit(program["rate"])
        self.db_path, self.scan_id = db_path, scan_id
        self.db: Database | None = None

    def running(self) -> None:
        self.db = Database(self.db_path)

    def done(self) -> None:
        if self.db:
            self.db.close()

    def _log(self, method: str, url: str, status: int | None, blocked: str | None = None) -> None:
        if self.db:
            self.db.log_request(self.scan_id, method, url, status, blocked)

    def http_connect(self, flow: http.HTTPFlow) -> None:
        # Refused here so that not even a TLS handshake reaches an out-of-scope host.
        decision = self.scope.check_host(flow.request.host, flow.request.port)
        if not decision.allowed:
            self._log("CONNECT", f"{flow.request.host}:{flow.request.port}", None, decision.reason)
            flow.response = http.Response.make(403, b"Blocked by S4nt3t: out of scope")

    def _refusal(self, flow: http.HTTPFlow) -> str | None:
        request = flow.request
        decision = self.scope.check(
            request.method, request.scheme, request.host, request.port, request.path
        )
        if not decision.allowed:
            return decision.reason
        # A shared server picks the site by the TLS name or this header, so both must name
        # the host that was checked.
        tls_name = flow.client_conn.sni
        if tls_name and normalise_host(tls_name) != normalise_host(request.host):
            return f"TLS name is {tls_name}"
        named = request.host_header
        if named:
            bare = named.rsplit(":", 1)[0] if not named.endswith("]") else named
            if normalise_host(bare) != normalise_host(request.host):
                return f"Host header names {named}"
        if any(name in request.headers for name in _OVERRIDES):
            return "The request tries to override its method"
        if "upgrade" in request.headers:
            return "Connection upgrades are not allowed"
        return None

    async def request(self, flow: http.HTTPFlow) -> None:
        if flow.response or flow.error:
            return
        try:
            reason = self._refusal(flow)
        except ValueError as exc:
            reason = str(exc)
        if reason:
            self._log(flow.request.method, flow.request.url, None, reason)
            # Dropped, not answered: a reply could be mistaken for the target's own.
            flow.kill()
            return
        for name, value in self.headers.items():
            flow.request.headers[name] = value
        if self.user_agent:
            flow.request.headers["User-Agent"] = self.user_agent
        await self.limit.wait()

    async def server_connect(self, data: server_hooks.ServerConnectionHookData) -> None:
        address = data.server.address
        if not address:
            data.server.error = "No address"
            return
        host, port = address[0], address[1]
        decision = self.scope.check_host(host, port)
        if not decision.allowed:
            data.server.error = decision.reason
            return
        try:
            ipaddress.ip_address(host)
            found = [host]
        except ValueError:
            try:
                info = await asyncio.get_running_loop().getaddrinfo(
                    host, port, type=socket.SOCK_STREAM
                )
            except OSError as exc:
                data.server.error = f"Could not look up {host}: {exc}"
                return
            # IPv4 first: many machines, WSL included, look up IPv6 addresses they can't reach.
            info.sort(key=lambda entry: entry[0] != socket.AF_INET)
            found = [str(entry[4][0]) for entry in info]
        for ip in found:
            decision = self.scope.check_address(ip)
            if not decision.allowed:
                self._log("CONNECT", f"{host}:{port}", None, decision.reason)
                data.server.error = decision.reason
                return
        # Connect to the address that was checked, so a second lookup can't change it.
        data.server.address = (found[0], port)

    def response(self, flow: http.HTTPFlow) -> None:
        if flow.request.method != "CONNECT":
            self._log(flow.request.method, flow.request.url, flow.response.status_code)

    def error(self, flow: http.HTTPFlow) -> None:
        if flow.error and flow.error.msg != flow.error.KILLED_MESSAGE:
            self._log(flow.request.method, flow.request.url, None, f"Failed: {flow.error.msg}")


class Gateway:
    """Runs the proxy on its own thread for as long as a scan lasts."""

    def __init__(self, scope: Scope, program: dict, db_path: Path, scan_id: int):
        self.guard = Guard(scope, program, db_path, scan_id)
        self.certs = home() / "gateway"
        self.port = 0
        self.password = secrets.token_urlsafe(24)
        self._ready = threading.Event()
        self._error: BaseException | None = None
        self._master: Master | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._thread = threading.Thread(target=self._run, name="gateway", daemon=True)

    @property
    def url(self) -> str:
        return f"http://s4nt3t:{self.password}@127.0.0.1:{self.port}"

    @property
    def alive(self) -> bool:
        return self._thread.is_alive() and self._error is None

    def _run(self) -> None:
        try:
            asyncio.run(self._serve())
        except BaseException as exc:  # reported to the scan, which then stops
            self._error = exc
        finally:
            self._ready.set()

    async def _serve(self) -> None:
        logging.getLogger("mitmproxy").setLevel(logging.ERROR)
        self._loop = asyncio.get_running_loop()
        master = Master(options.Options(confdir=str(self.certs)))
        self._master = master
        server = proxyserver.Proxyserver()
        master.addons.add(
            core.Core(),
            proxyauth.ProxyAuth(),
            disable_h2c.DisableH2C(),
            server,
            next_layer.NextLayer(),
            tlsconfig.TlsConfig(),
            self.guard,
        )
        master.options.update(
            listen_host="127.0.0.1",
            listen_port=0,
            proxyauth=f"s4nt3t:{self.password}",
            connection_strategy="lazy",  # check the request before connecting
            upstream_cert=False,  # and never peek at the target's certificate first
            rawtcp=False,
            websocket=False,
            http3=False,
            ssl_insecure=True,  # targets with broken certificates still need testing
            body_size_limit="10m",
        )
        task = asyncio.create_task(master.run())
        while not task.done():
            addresses = server.listen_addrs()
            if addresses:
                self.port = addresses[0][1]
                self._ready.set()
                break
            await asyncio.sleep(0.02)
        try:
            await task
        finally:
            await server.servers.update([])  # close the listening socket too

    def __enter__(self) -> Gateway:
        self._thread.start()
        self._ready.wait(20)
        if self._error or not self.port:
            raise RuntimeError(f"The gateway could not start: {self._error or 'timed out'}")
        return self

    def __exit__(self, *_exc: object) -> None:
        if self._master and self._loop and self._thread.is_alive():
            self._loop.call_soon_threadsafe(self._master.shutdown)
        self._thread.join(10)

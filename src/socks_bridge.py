"""Local HTTP proxy that forwards browser traffic through an authenticated SOCKS5 proxy.

Chromium and Firefox can't authenticate to SOCKS5 proxies, so browser launches point at this
loopback-only HTTP proxy, which does the SOCKS5 handshake (RFC 1928/1929) with the configured
credentials. The bridge itself requires a random per-process Basic credential.
"""

import asyncio
import base64
import contextlib
import ipaddress
import secrets
from urllib.parse import unquote, urlsplit

_BRIDGE_USER = "lmab"
_BRIDGE_PASSWORD = secrets.token_urlsafe(24)
_MAX_HEAD_BYTES = 65536
_CONNECT_TIMEOUT = 30.0

# (event loop, upstream SOCKS URL) -> (server, port)
_BRIDGES: dict[tuple[asyncio.AbstractEventLoop, str], tuple[asyncio.AbstractServer, int]] = {}


class SocksError(Exception):
    pass


def _encode_address(host: str) -> bytes:
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        name = host.encode("idna")
        if len(name) > 255:
            raise SocksError("destination hostname too long") from None
        return b"\x03" + bytes([len(name)]) + name
    return (b"\x01" if ip.version == 4 else b"\x04") + ip.packed


async def socks5_open_connection(
    proxy_host: str,
    proxy_port: int,
    dest_host: str,
    dest_port: int,
    username: str = "",
    password: str = "",
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    """Open a TCP stream to `dest_host:dest_port` through a SOCKS5 proxy (remote DNS)."""
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(proxy_host, proxy_port), _CONNECT_TIMEOUT
    )
    try:
        methods = b"\x00\x02" if (username or password) else b"\x00"
        writer.write(b"\x05" + bytes([len(methods)]) + methods)
        await writer.drain()
        ver, method = await asyncio.wait_for(reader.readexactly(2), _CONNECT_TIMEOUT)
        if ver != 5:
            raise SocksError("proxy is not a SOCKS5 server")
        if method == 2:
            user_b = username.encode("utf-8")
            pass_b = password.encode("utf-8")
            if len(user_b) > 255 or len(pass_b) > 255:
                raise SocksError("SOCKS5 credentials too long")
            writer.write(b"\x01" + bytes([len(user_b)]) + user_b + bytes([len(pass_b)]) + pass_b)
            await writer.drain()
            _, status = await asyncio.wait_for(reader.readexactly(2), _CONNECT_TIMEOUT)
            if status != 0:
                raise SocksError("SOCKS5 authentication failed")
        elif method != 0:
            raise SocksError("SOCKS5 proxy rejected the offered authentication methods")

        writer.write(
            b"\x05\x01\x00" + _encode_address(dest_host) + int(dest_port).to_bytes(2, "big")
        )
        await writer.drain()
        _, rep, _, atyp = await asyncio.wait_for(reader.readexactly(4), _CONNECT_TIMEOUT)
        if rep != 0:
            raise SocksError(f"SOCKS5 connect failed (reply code {rep})")
        if atyp == 1:
            await reader.readexactly(4)
        elif atyp == 4:
            await reader.readexactly(16)
        elif atyp == 3:
            await reader.readexactly((await reader.readexactly(1))[0])
        else:
            raise SocksError("invalid SOCKS5 reply")
        await reader.readexactly(2)
    except BaseException:
        writer.close()
        raise
    return reader, writer


def _split_host_port(authority: str, default_port: int) -> tuple[str, int]:
    if authority.startswith("["):
        host, _, rest = authority[1:].partition("]")
        port = rest[1:] if rest.startswith(":") else ""
    else:
        host, _, port = (
            authority.rpartition(":") if authority.count(":") == 1 else (authority, "", "")
        )
    return host, int(port) if port else default_port


def _authorized(head_lines: list[str]) -> bool:
    expected = base64.b64encode(f"{_BRIDGE_USER}:{_BRIDGE_PASSWORD}".encode()).decode()
    for line in head_lines[1:]:
        name, _, value = line.partition(":")
        if name.strip().lower() == "proxy-authorization":
            scheme, _, token = value.strip().partition(" ")
            if scheme.lower() == "basic" and secrets.compare_digest(token.strip(), expected):
                return True
    return False


async def _pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        while True:
            data = await reader.read(65536)
            if not data:
                break
            writer.write(data)
            await writer.drain()
    except Exception:
        pass
    finally:
        with contextlib.suppress(Exception):
            writer.close()


async def _handle_client(
    upstream: tuple[str, int, str, str],
    client_reader: asyncio.StreamReader,
    client_writer: asyncio.StreamWriter,
) -> None:
    remote_writer: asyncio.StreamWriter | None = None
    try:
        try:
            head = await asyncio.wait_for(client_reader.readuntil(b"\r\n\r\n"), _CONNECT_TIMEOUT)
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, asyncio.TimeoutError):
            return
        lines = head.decode("latin-1").split("\r\n")
        parts = lines[0].split(" ")
        if len(parts) != 3:
            client_writer.write(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
            return
        method, target, version = parts
        if not _authorized(lines):
            client_writer.write(
                b"HTTP/1.1 407 Proxy Authentication Required\r\n"
                b'Proxy-Authenticate: Basic realm="lmarenabridge"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n'
            )
            return

        if method.upper() == "CONNECT":
            dest_host, dest_port = _split_host_port(target, 443)
            forward = b""
        else:
            parsed = urlsplit(target)
            if parsed.scheme.lower() != "http" or not parsed.hostname:
                client_writer.write(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                return
            dest_host, dest_port = parsed.hostname, parsed.port or 80
            path = parsed.path or "/"
            if parsed.query:
                path += "?" + parsed.query
            kept = [
                line
                for line in lines[1:]
                if line
                and line.partition(":")[0].strip().lower()
                not in ("proxy-authorization", "proxy-connection", "connection", "keep-alive")
            ]
            # One upstream request per client connection keeps origin routing unambiguous.
            forward = "\r\n".join(
                [f"{method} {path} {version}", *kept, "Connection: close", "", ""]
            ).encode("latin-1")

        proxy_host, proxy_port, username, password = upstream
        try:
            remote_reader, remote_writer = await socks5_open_connection(
                proxy_host, proxy_port, dest_host, dest_port, username, password
            )
        except Exception:
            client_writer.write(
                b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            )
            return

        if forward:
            remote_writer.write(forward)
            await remote_writer.drain()
        else:
            client_writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await client_writer.drain()
        await asyncio.gather(
            _pipe(client_reader, remote_writer), _pipe(remote_reader, client_writer)
        )
    except Exception:
        pass
    finally:
        for w in (client_writer, remote_writer):
            if w is not None:
                with contextlib.suppress(Exception):
                    w.close()


async def get_socks_bridge_proxy(upstream_url: str) -> dict[str, str]:
    """Return a Playwright `proxy` dict for a loopback bridge to the authenticated SOCKS5 `upstream_url`."""
    parsed = urlsplit(upstream_url)
    if not parsed.hostname or not parsed.port:
        raise ValueError("SOCKS proxy URL needs a host and port")
    loop = asyncio.get_running_loop()
    for stale_key in [k for k in _BRIDGES if k[0].is_closed()]:
        del _BRIDGES[stale_key]
    key = (loop, upstream_url)
    existing = _BRIDGES.get(key)
    if existing is None or not existing[0].is_serving():
        # Listeners for earlier proxy settings stay open: a browser launched with one may still be running.
        upstream = (
            parsed.hostname,
            parsed.port,
            unquote(parsed.username or ""),
            unquote(parsed.password or ""),
        )
        server = await asyncio.start_server(
            lambda r, w: _handle_client(upstream, r, w), "127.0.0.1", 0, limit=_MAX_HEAD_BYTES
        )
        existing = (server, server.sockets[0].getsockname()[1])
        _BRIDGES[key] = existing
    return {
        "server": f"http://127.0.0.1:{existing[1]}",
        "username": _BRIDGE_USER,
        "password": _BRIDGE_PASSWORD,
    }

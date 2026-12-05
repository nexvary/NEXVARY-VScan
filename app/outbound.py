"""Direct, bounded HTTP reads within an authorized target's origin and path."""
from __future__ import annotations

import ipaddress
import re
import socket
import time
from urllib.parse import unquote

import httpx

MAX_RESPONSE_BYTES = 1_500_000
TRANSITION_NETWORKS = tuple(map(ipaddress.ip_network, ('64:ff9b::/96', '64:ff9b:1::/48', '2002::/16', '2001::/32')))


def _path(url: httpx.URL) -> str:
    path = url.raw_path.split(b"?", 1)[0].decode("ascii")
    if re.search(r"%2f|%5c|%3b", path, re.IGNORECASE) or ";" in path:
        raise ValueError("Ambiguous target path")
    decoded = unquote(path, errors="strict")
    # Ambiguous encodings and dot segments can be interpreted differently upstream.
    if "%" in decoded or "\\" in decoded or any(ord(char) < 32 or ord(char) == 127 for char in decoded):
        raise ValueError("Ambiguous target path")
    if any(segment in {".", ".."} for segment in decoded.split("/")):
        raise ValueError("Ambiguous target path")
    return decoded


def in_scope(url: str, target: str) -> bool:
    try:
        candidate, approved = httpx.URL(url), httpx.URL(target)
        if candidate.scheme not in {"http", "https"} or not candidate.host or candidate.userinfo:
            return False
        if (candidate.scheme, candidate.raw_host, candidate.port) != (
            approved.scheme, approved.raw_host, approved.port
        ):
            return False
        prefix = _path(approved).rstrip("/")
        path = _path(candidate)
        return path == prefix or path.startswith(prefix + "/")
    except (ValueError, httpx.InvalidURL):
        return False


def resolve_address(host: str, port: int, *, allow_loopback: bool = False) -> str:
    records = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    addresses = [ipaddress.ip_address(record[4][0]) for record in records]
    if not addresses:
        raise ValueError("Target has no addresses")
    for address in addresses:
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
            address = address.ipv4_mapped
        if allow_loopback and address.is_loopback:
            continue
        transition = isinstance(address, ipaddress.IPv6Address) and (
            address.scope_id is not None or address.is_site_local
            or any(address in network for network in TRANSITION_NETWORKS)
        )
        if not address.is_global or address.is_multicast or address.is_reserved or transition:
            raise ValueError("Target resolved to a non-public address")
    return str(addresses[0])


def get(url: str, target: str, *, user_agent: str, allow_loopback: bool = False) -> httpx.Response:
    if not in_scope(url, target):
        raise ValueError("Request outside authorized scope")
    original = httpx.URL(url)
    host = original.raw_host.decode("ascii")
    address = resolve_address(host, original.port or (443 if original.scheme == "https" else 80),
                              allow_loopback=allow_loopback)
    # The socket connects to the validated address. Host and TLS retain the verified origin.
    pinned = original.copy_with(host=address)
    authority = f"[{host}]" if ":" in host else host
    if original.port is not None:
        authority = f"{authority}:{original.port}"
    headers = {"Host": authority, "User-Agent": user_agent, "Accept-Encoding": "identity"}
    deadline = time.monotonic() + 15
    with httpx.Client(timeout=8, trust_env=False, follow_redirects=False) as client:
        with client.stream("GET", pinned, headers=headers, extensions={"sni_hostname": host}) as response:
            if response.headers.get("content-encoding", "identity").lower() != "identity":
                raise ValueError("Unexpected response content encoding")
            body = bytearray()
            for chunk in response.iter_raw():
                if time.monotonic() > deadline:
                    raise TimeoutError("Response exceeded time limit")
                if len(body) + len(chunk) > MAX_RESPONSE_BYTES:
                    raise ValueError("Response exceeds byte limit")
                body.extend(chunk)
            return httpx.Response(response.status_code, headers=response.headers,
                                  content=bytes(body), request=httpx.Request("GET", original))

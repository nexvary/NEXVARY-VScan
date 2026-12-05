import socket

import httpx
import pytest

from app import outbound


@pytest.mark.parametrize("url", [
    "http://example.com/start",
    "https://example.com:444/start",
    "https://other.example.com/start",
    "https://example.com/starting",
    "https://example.com/start/%2e%2e/private",
    "https://example.com/start/%252e%252e/private",
    "https://example.com/start/%5cprivate",
    "https://user@example.com/start",
])
def test_scope_blocks_other_origins_and_paths(url):
    assert not outbound.in_scope(url, "https://example.com/start")


@pytest.mark.parametrize("address", [
    "127.0.0.1", "169.254.169.254", "100.100.100.200",
    "10.0.0.1", "::ffff:127.0.0.1", "fc00::1", "ff00::1",
])
def test_resolver_rejects_mixed_public_and_disallowed_addresses(monkeypatch, address):
    monkeypatch.setattr(socket, "getaddrinfo", lambda *args, **kwargs: [
        (None, None, None, None, ("93.184.216.34", 443)),
        (None, None, None, None, (address, 443)),
    ])
    with pytest.raises(ValueError, match="non-public"):
        outbound.resolve_address("example.com", 443)


def test_get_pins_connection_and_preserves_http_and_tls_identity(monkeypatch):
    real_client = httpx.Client
    lookups = []
    requests = []

    def resolve(host, port, **kwargs):
        lookups.append((host, port))
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    def respond(request):
        requests.append(request)
        return httpx.Response(302, headers={"Location": "https://example.com:444/private"}, stream=httpx.ByteStream(b""))

    def client(**kwargs):
        assert kwargs["trust_env"] is False
        assert kwargs["follow_redirects"] is False
        return real_client(transport=httpx.MockTransport(respond), **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", resolve)
    monkeypatch.setattr(outbound.httpx, "Client", client)
    target = "https://example.com:8443/start"
    response = outbound.get(target + "?q=1", target, user_agent="VScan QA")
    assert response.status_code == 302
    assert response.url.host == "example.com"
    assert lookups == [("example.com", 8443)]
    assert len(requests) == 1
    request = requests[0]
    assert str(request.url) == "https://93.184.216.34:8443/start?q=1"
    assert request.headers["host"] == "example.com:8443"
    assert request.extensions["sni_hostname"] == "example.com"
    with pytest.raises(ValueError, match="outside authorized scope"):
        outbound.get(response.headers["location"], target, user_agent="VScan QA")
    assert len(requests) == 1


def test_cookie_analysis_uses_flags_and_discards_all_cookie_values(monkeypatch):
    from app import scanner

    findings = []

    def capture(db, scan, severity, title, detail, remediation, endpoint, **metadata):
        if metadata.get("category") == "Session":
            findings.append((title, metadata["evidence"]))

    monkeypatch.setattr(scanner, "_add_finding", capture)
    monkeypatch.setattr(scanner, "_add_surface", lambda *args, **kwargs: None)
    response = httpx.Response(200, headers={
        "set-cookie": "session=secure-httponly-samesite; Path=/qa-private-value",
    })
    scanner._analyze_response(None, None, "https://example.test", response, "")
    assert len(findings) == 3
    assert {evidence for _, evidence in findings} == {"Set-Cookie attributes: path"}

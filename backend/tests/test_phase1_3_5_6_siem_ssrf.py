"""Adversarial outbound SIEM destination validation tests."""
from __future__ import annotations

import asyncio
import datetime as dt
import ipaddress
import inspect
import re
import ssl
import socket
from pathlib import Path

import httpcore
import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from backend.services.siem_forwarder import (
    SIEMDestinationValidationError,
    SIEMForwarder,
    _PinnedAddressNetworkBackend,
    _PinnedAddressHTTPTransport,
    _parse_https_destination,
    _resolve_destinations,
    sanitize_siem_error,
    _validated_public_address,
)
from config.settings import settings


def _answer(address: str, *, family: int = socket.AF_INET, port: int = 443):
    sockaddr = (address, port, 0, 0) if family == socket.AF_INET6 else (address, port)
    return [(family, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", sockaddr)]


@pytest.mark.parametrize(
    "address",
    [
        "127.0.0.1",
        "10.0.0.8",
        "172.16.0.8",
        "192.168.1.8",
        "169.254.169.254",
        "0.0.0.0",
        "224.0.0.1",
        "::1",
        "fc00::1",
        "fe80::1",
        "::",
        "ff02::1",
        "::ffff:127.0.0.1",
    ],
)
def test_prohibited_ipv4_ipv6_and_metadata_addresses_are_rejected(address: str):
    with pytest.raises(SIEMDestinationValidationError):
        _validated_public_address(address)


@pytest.mark.parametrize(
    "url",
    [
        "http://siem.example/collector",
        "https://user:password@siem.example/collector",
        "https://siem.example/collector?redirect=http://127.0.0.1",
        "https://siem.example/collector#fragment",
        "https://[127.0.0.1]/collector",
        "https://[::1]/collector",
        "https://siem..example/collector",
        "https://siem.example:0/collector",
        "https://siem.example:99999/collector",
    ],
)
def test_malformed_or_unsafe_http_urls_are_rejected(url: str):
    with pytest.raises(SIEMDestinationValidationError):
        _parse_https_destination(url)


def test_dns_mixed_public_and_private_answers_fail_before_http_transport():
    contacted = False

    def resolver(host, port, *, type, proto):
        return _answer("93.184.216.34", port=port) + _answer("10.0.0.8", port=port)

    def transport_factory(_address):
        nonlocal contacted
        contacted = True
        raise AssertionError("unsafe DNS result must never reach HTTP transport")

    forwarder = SIEMForwarder(resolver=resolver, http_transport_factory=transport_factory)
    forwarder.enabled = True
    forwarder.splunk_hec_endpoint = "https://siem.example/collector"
    forwarder.api_token = "secret-token"

    with pytest.raises(RuntimeError):
        asyncio.run(forwarder.deliver_payload(event_id="mixed", payload={"safe": True}))
    assert contacted is False


def test_dns_failure_fails_closed_without_contacting_http():
    contacted = False

    def resolver(*args, **kwargs):
        raise socket.gaierror("resolver unavailable")

    def transport_factory(_address):
        nonlocal contacted
        contacted = True
        raise AssertionError("DNS failure must never reach HTTP transport")

    forwarder = SIEMForwarder(resolver=resolver, http_transport_factory=transport_factory)
    forwarder.enabled = True
    forwarder.splunk_hec_endpoint = "https://siem.example/collector"
    forwarder.api_token = "secret-token"

    with pytest.raises(RuntimeError):
        asyncio.run(forwarder.deliver_payload(event_id="dns-failure", payload={"secret": "payload"}))
    assert contacted is False


def test_legitimate_https_endpoint_uses_validated_address_and_no_secret_in_error():
    pinned: list[str] = []

    def resolver(host, port, *, type, proto):
        return _answer("93.184.216.34", port=port)

    async def handler(request: httpx.Request) -> httpx.Response:
        await request.aread()
        return httpx.Response(200, json={"text": "Success"}, request=request)

    def transport_factory(address):
        pinned.append(address)
        return httpx.MockTransport(handler)

    forwarder = SIEMForwarder(resolver=resolver, http_transport_factory=transport_factory)
    forwarder.enabled = True
    forwarder.splunk_hec_endpoint = "https://hec.example/services/collector"
    forwarder.api_token = "secret-token"

    result = asyncio.run(forwarder.deliver_payload(event_id="legitimate", payload={"safe": True}))
    assert result["destinations"] == ["splunk_hec"]
    assert pinned == ["93.184.216.34"]


def test_redirect_is_not_followed_to_prohibited_destination():
    requests = 0

    def resolver(host, port, *, type, proto):
        return _answer("93.184.216.34", port=port)

    async def handler(request: httpx.Request) -> httpx.Response:
        nonlocal requests
        requests += 1
        return httpx.Response(
            302,
            headers={"Location": "https://127.0.0.1/collector"},
            request=request,
        )

    forwarder = SIEMForwarder(
        resolver=resolver,
        http_transport_factory=lambda _address: httpx.MockTransport(handler),
    )
    forwarder.enabled = True
    forwarder.splunk_hec_endpoint = "https://hec.example/collector"
    forwarder.api_token = "secret-token"

    with pytest.raises(RuntimeError):
        asyncio.run(forwarder.deliver_payload(event_id="redirect", payload={"safe": True}))
    assert requests == 1


def test_udp_private_destination_is_rejected_before_socket_creation():
    created = False

    def resolver(host, port, *, type, proto):
        return _answer("192.168.1.20", port=port)

    def forbidden_socket(*args, **kwargs):
        nonlocal created
        created = True
        raise AssertionError("unsafe UDP destination must never create a socket")

    forwarder = SIEMForwarder(resolver=resolver)
    forwarder.enabled = True
    forwarder.splunk_hec_endpoint = None
    forwarder.syslog_host = "syslog.example"
    forwarder.syslog_port = 514

    async def _run_with_socket_guard():
        import backend.services.siem_forwarder as module

        original = module.socket.socket
        module.socket.socket = forbidden_socket
        try:
            with pytest.raises(RuntimeError):
                await forwarder.deliver_payload(event_id="udp-private", payload={"safe": True})
        finally:
            module.socket.socket = original

    asyncio.run(_run_with_socket_guard())
    assert created is False


def test_loopback_destination_is_rejected_by_production_forwarder():
    forwarder = SIEMForwarder(
        resolver=lambda host, port, *, type, proto: _answer("127.0.0.1", port=port),
    )
    forwarder.enabled = True
    forwarder.splunk_hec_endpoint = None
    forwarder.syslog_host = "loopback.example"
    forwarder.syslog_port = 514

    with pytest.raises(RuntimeError):
        asyncio.run(forwarder.deliver_payload(event_id="loopback", payload={"safe": True}))


def test_siem_error_sanitization_redacts_auth_schemes_urls_and_runtime_token(monkeypatch):
    monkeypatch.setattr(settings, "SIEM_SPLUNK_HEC_TOKEN", "settings-token")
    message = (
        "RuntimeError: Authorization: Bearer bearer-secret, "
        "authorization=Basic basic-secret; Authorization: Splunk splunk-secret "
        "url=https://user:password@siem.example/path/settings-token?token=query-secret#fragment "
        "secret_id=secret-id-value"
    )
    sanitized = sanitize_siem_error(message, additional_secrets=("runtime-token", "splunk-secret"))
    assert "RuntimeError" in sanitized
    assert "Authorization: [REDACTED]" in sanitized
    for secret in (
        "bearer-secret",
        "basic-secret",
        "splunk-secret",
        "settings-token",
        "runtime-token",
        "password",
        "query-secret",
        "secret-id-value",
    ):
        assert secret not in sanitized
    assert "[REDACTED_URL]" in sanitized
    assert "authorization=" in sanitized.lower()


def test_forwarder_sanitizes_runtime_api_token_not_in_settings(monkeypatch):
    def resolver(host, port, *, type, proto):
        return _answer("93.184.216.34", port=port)

    def transport_factory(_address):
        return httpx.MockTransport(
            lambda request: (_ for _ in ()).throw(
                RuntimeError("Authorization=Custom runtime-token")
            )
        )

    monkeypatch.setattr(settings, "SIEM_SPLUNK_HEC_TOKEN", "settings-token")
    forwarder = SIEMForwarder(resolver=resolver, http_transport_factory=transport_factory)
    forwarder.enabled = True
    forwarder.splunk_hec_endpoint = "https://hec.example/collector"
    forwarder.api_token = "runtime-token"

    with pytest.raises(RuntimeError) as exc_info:
        asyncio.run(forwarder.deliver_payload(event_id="runtime-token", payload={"safe": True}))
    assert "runtime-token" not in str(exc_info.value)
    assert "Authorization=[REDACTED]" in str(exc_info.value)


def _create_test_certificate(tmp_path: Path, hostname: str) -> tuple[Path, Path, Path]:
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "GuardAxis SIEM Test CA")])
    now = dt.datetime.now(dt.timezone.utc)
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=1))
        .not_valid_after(now + dt.timedelta(minutes=5))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )

    server_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    server_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hostname)])
    server_cert = (
        x509.CertificateBuilder()
        .subject_name(server_name)
        .issuer_name(ca_name)
        .public_key(server_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=1))
        .not_valid_after(now + dt.timedelta(minutes=5))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(hostname)]), critical=False)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )

    ca_path = tmp_path / "ca.crt"
    cert_path = tmp_path / "server.crt"
    key_path = tmp_path / "server.key"
    ca_path.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    cert_path.write_bytes(server_cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        server_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    return ca_path, cert_path, key_path


class _LocalTLSBackend(httpcore.AsyncNetworkBackend):
    def __init__(self, local_port: int, pinned_address: str) -> None:
        from httpcore._backends.anyio import AnyIOBackend

        self.local_port = local_port
        self.pinned_address = pinned_address
        self.calls: list[tuple[str, int]] = []
        self.requested_hosts: list[tuple[str, int]] = []
        self._delegate = AnyIOBackend()

    async def connect_tcp(self, host, port, **kwargs):
        self.requested_hosts.append((host, port))
        self.calls.append((self.pinned_address, self.local_port))
        return await self._delegate.connect_tcp(
            "127.0.0.1",
            self.local_port,
            timeout=kwargs.get("timeout"),
            local_address=None,
            socket_options=kwargs.get("socket_options"),
        )

    async def connect_unix_socket(self, path, **kwargs):
        return await self._delegate.connect_unix_socket(path, **kwargs)

    async def sleep(self, seconds):
        await self._delegate.sleep(seconds)


async def _run_tls_transport_case(tmp_path: Path, certificate_hostname: str, expect_success: bool):
    ca_path, cert_path, key_path = _create_test_certificate(tmp_path, certificate_hostname)
    server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_context.load_cert_chain(certfile=cert_path, keyfile=key_path)
    client_context = ssl.create_default_context(cafile=ca_path)
    sni_names: list[str | None] = []
    request_hosts: list[str] = []
    request_complete = asyncio.Event()

    def servername_callback(ssl_socket, server_name, ssl_context):
        sni_names.append(server_name)

    server_context.set_servername_callback(servername_callback)

    async def handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        try:
            raw_headers = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=2.0)
            header_lines = raw_headers.decode("iso-8859-1").split("\r\n")
            request_hosts.append(next(line.split(":", 1)[1].strip() for line in header_lines if line.lower().startswith("host:")))
            content_length = next(
                int(line.split(":", 1)[1].strip())
                for line in header_lines
                if line.lower().startswith("content-length:")
            )
            await reader.readexactly(content_length)
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK")
            await writer.drain()
            request_complete.set()
        finally:
            writer.close()
            await writer.wait_closed()

    server = await asyncio.start_server(handler, "127.0.0.1", 0, ssl=server_context)
    local_port = server.sockets[0].getsockname()[1]
    backend = _LocalTLSBackend(local_port, "93.184.216.34")
    transport = _PinnedAddressHTTPTransport(
        "93.184.216.34",
        verify=client_context,
        network_backend=backend,
    )
    try:
        async with httpx.AsyncClient(transport=transport, follow_redirects=False, timeout=2.0) as client:
            if expect_success:
                response = await client.post(f"https://siem.test:{local_port}/collector", content=b"event")
                assert response.status_code == 200
                await asyncio.wait_for(request_complete.wait(), timeout=2.0)
            else:
                with pytest.raises(Exception):
                    await client.post(f"https://siem.test:{local_port}/collector", content=b"event")
    finally:
        server.close()
        await server.wait_closed()

    return backend, sni_names, request_hosts


def test_real_pinned_transport_preserves_sni_hostname_verification_and_authority(tmp_path):
    async def _run():
        return await _run_tls_transport_case(tmp_path, "siem.test", True)

    backend, sni_names, request_hosts = asyncio.run(_run())
    assert backend.calls == [("93.184.216.34", backend.local_port)]
    assert backend.requested_hosts == [("siem.test", backend.local_port)]
    assert sni_names == ["siem.test"]
    assert request_hosts == [f"siem.test:{backend.local_port}"]


def test_real_pinned_transport_rejects_wrong_certificate_hostname(tmp_path):
    async def _run():
        return await _run_tls_transport_case(tmp_path, "wrong.test", False)

    backend, sni_names, request_hosts = asyncio.run(_run())
    assert backend.calls == [("93.184.216.34", backend.local_port)]
    assert backend.requested_hosts == [("siem.test", backend.local_port)]
    assert sni_names == ["siem.test"]
    assert request_hosts == []


def test_pinned_transport_compatibility_surface_matches_installed_versions():
    assert inspect.signature(httpcore.AsyncNetworkBackend.connect_tcp)
    assert inspect.signature(httpx.AsyncBaseTransport.handle_async_request)
    assert re.match(r"^1\.0\.\d+$", httpcore.__version__)


def test_dns_rebinding_cannot_change_the_pinned_tcp_destination():
    class _Backend:
        def __init__(self):
            self.hosts: list[str] = []

        async def connect_tcp(self, host, port, **kwargs):
            self.hosts.append(host)
            return None

    backend = _Backend()
    pinned = _PinnedAddressNetworkBackend("93.184.216.34")
    pinned._backend = backend

    asyncio.run(pinned.connect_tcp("attacker.example", 443, timeout=1.0))
    assert backend.hosts == ["93.184.216.34"]


def test_each_delivery_attempt_revalidates_dns_before_retry():
    resolutions = 0
    transports = 0

    def resolver(host, port, *, type, proto):
        nonlocal resolutions
        resolutions += 1
        if resolutions == 1:
            return _answer("93.184.216.34", port=port)
        return _answer("169.254.169.254", port=port)

    def transport_factory(_address):
        nonlocal transports
        transports += 1
        return httpx.MockTransport(
            lambda request: (_ for _ in ()).throw(httpx.ConnectError("temporary failure", request=request))
        )

    forwarder = SIEMForwarder(resolver=resolver, http_transport_factory=transport_factory)
    forwarder.enabled = True
    forwarder.splunk_hec_endpoint = "https://hec.example/collector"
    forwarder.api_token = "secret-token"

    for event_id in ("attempt-1", "attempt-2"):
        with pytest.raises(RuntimeError):
            asyncio.run(forwarder.deliver_payload(event_id=event_id, payload={"safe": True}))

    assert resolutions == 2
    assert transports == 1


def test_ipv4_mapped_and_unusual_ip_answers_are_validated():
    with pytest.raises(SIEMDestinationValidationError):
        _resolve_destinations(
            "siem.example",
            443,
            socktype=socket.SOCK_STREAM,
            protocol=socket.IPPROTO_TCP,
            resolver=lambda *args, **kwargs: _answer("::ffff:127.0.0.1"),
        )

    assert ipaddress.ip_address("93.184.216.34").is_global

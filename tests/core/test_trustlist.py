import base64
import re
from datetime import UTC, datetime, timedelta, tzinfo
from http.client import HTTPMessage
from pathlib import Path
from typing import IO, cast
from urllib.request import HTTPRedirectHandler, Request

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import NameOID
from structlog.testing import capture_logs

from zk_age_verifier.config import ConfigError, TrustSource
from zk_age_verifier.core import trustlist
from zk_age_verifier.core.trustlist import AnchorSet, UntrustedIssuer, load_anchors

# The test CA and the upstream test-issuer key its vendored leaf certifies.
TEST_ANCHOR_PEM = Path(__file__).parents[1] / "integration" / "credentials" / "test-anchor.pem"
VENDORED_ISSUER_X = 0xB4682EC20E06E8DF840B5DD32959798AB20C544D4DA50109FF4684D06FD261FC

# Real certificates, not ones this suite builds. See tests/data/README.md.
AV_ISSUER_CA_PEM = Path(__file__).parents[1] / "data" / "av-issuer-ca-01.pem"
AV_DOCUMENT_SIGNER_PEM = Path(__file__).parents[1] / "data" / "av-document-signer-001.pem"
AV_DOCUMENT_SIGNER_X = 0x6789E96E797E2E04F7F3CBB54A12410412410DB000FB6D63DC977D8B5D35A4F9
AV_DOCUMENT_SIGNER_NOT_AFTER = datetime(2026, 9, 24, 10, 57, 10, tzinfo=UTC)

# Real ETSI TS 119 612 trusted lists, not ones this suite builds. See
# tests/data/README.md. The fingerprints are SHA-256 over the DER certificate.
AV_TL_PRODUCTION_XML = Path(__file__).parents[1] / "data" / "av-tl-production-2026-11-15.xml"
AV_TL_ACCEPTANCE_XML = Path(__file__).parents[1] / "data" / "av-tl-acceptance-2026-11-15.xml"
AV_TL_PRODUCTION_RECOGNIZED = ("1dc89e870cddac990f5585a0265568522531af678592cc73effd9f8706f55995",)
AV_TL_ACCEPTANCE_RECOGNIZED_COUNT = 12
AV_TL_ACCEPTANCE_DEPRECATED = "a8234aa8339797c917286fb74797dc538acbbec6fcccb146b984d494a000a349"
AV_TL_ACCEPTANCE_LIST_SIGNER = "0ccf87a5abf4db89bde4e10202e2523296bea7d835ba6a5a41054b9e1e6b8949"

NOW = datetime.now(UTC)


def _key_usage(*, digital_signature: bool = False, key_cert_sign: bool = False) -> x509.KeyUsage:
    return x509.KeyUsage(
        digital_signature=digital_signature,
        content_commitment=False,
        key_encipherment=False,
        data_encipherment=False,
        key_agreement=False,
        key_cert_sign=key_cert_sign,
        crl_sign=False,
        encipher_only=False,
        decipher_only=False,
    )


def _cert(
    key: ec.EllipticCurvePrivateKey,
    subject: str,
    issuer: str,
    signer: ec.EllipticCurvePrivateKey,
    *,
    ca: bool = False,
    not_before: datetime | None = None,
    not_after: datetime | None = None,
    key_usage: x509.KeyUsage | None = None,
    with_key_usage: bool = True,
    critical: bool = True,
) -> x509.Certificate:
    builder = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject)]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer)]))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before or NOW - timedelta(days=1))
        .not_valid_after(not_after or NOW + timedelta(days=365))
    )
    if with_key_usage:
        usage = key_usage or _key_usage(digital_signature=not ca, key_cert_sign=ca)
        builder = builder.add_extension(usage, critical=critical)
    if ca:
        builder = builder.add_extension(
            x509.BasicConstraints(ca=True, path_length=None), critical=True
        )
    return builder.sign(signer, hashes.SHA256())


def _self_signed(subject: str = "anchor", not_after: datetime | None = None) -> x509.Certificate:
    key = ec.generate_private_key(ec.SECP256R1())
    return _cert(
        key,
        subject,
        subject,
        key,
        ca=True,
        not_after=not_after,
        key_usage=_key_usage(digital_signature=True, key_cert_sign=True),
    )


def _xy(key: ec.EllipticCurvePrivateKey) -> tuple[int, int]:
    numbers = key.public_key().public_numbers()
    return numbers.x, numbers.y


def test_exact_match_accepted() -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    anchor = _cert(
        key,
        "anchor",
        "anchor",
        key,
        ca=True,
        key_usage=_key_usage(digital_signature=True, key_cert_sign=True),
    )
    assert AnchorSet((anchor,)).resolve(anchor) == _xy(key)


def test_chained_leaf_accepted() -> None:
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca = _cert(ca_key, "CA", "CA", ca_key, ca=True)
    ds_key = ec.generate_private_key(ec.SECP256R1())
    ds = _cert(ds_key, "DS", "CA", ca_key)
    assert AnchorSet((ca,)).resolve(ds) == _xy(ds_key)


def test_leaf_without_key_usage_rejected() -> None:
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca = _cert(ca_key, "CA", "CA", ca_key, ca=True)
    ds_key = ec.generate_private_key(ec.SECP256R1())
    ds = _cert(ds_key, "DS", "CA", ca_key, with_key_usage=False)
    with pytest.raises(UntrustedIssuer):
        AnchorSet((ca,)).resolve(ds)


def test_leaf_without_digital_signature_rejected() -> None:
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca = _cert(ca_key, "CA", "CA", ca_key, ca=True)
    ds_key = ec.generate_private_key(ec.SECP256R1())
    ds = _cert(ds_key, "DS", "CA", ca_key, key_usage=_key_usage(key_cert_sign=True))
    with pytest.raises(UntrustedIssuer):
        AnchorSet((ca,)).resolve(ds)


def test_chained_anchor_without_key_cert_sign_rejected() -> None:
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca = _cert(ca_key, "CA", "CA", ca_key, ca=True, key_usage=_key_usage(digital_signature=True))
    ds_key = ec.generate_private_key(ec.SECP256R1())
    ds = _cert(ds_key, "DS", "CA", ca_key)
    with pytest.raises(UntrustedIssuer):
        AnchorSet((ca,)).resolve(ds)


def test_unrelated_cert_rejected() -> None:
    with pytest.raises(UntrustedIssuer):
        AnchorSet((_self_signed(),)).resolve(_self_signed("stranger"))


def test_untrusted_issuer_logs_presented_certificate_at_debug() -> None:
    stranger = _self_signed("stranger")
    with capture_logs() as logs, pytest.raises(UntrustedIssuer):
        AnchorSet((_self_signed(),)).resolve(stranger)
    (event,) = [entry for entry in logs if entry["event"] == "untrusted_issuer"]
    assert event["log_level"] == "debug"
    assert event["subject"] == "CN=stranger"
    assert event["sha256"] == stranger.fingerprint(hashes.SHA256()).hex()


def test_expired_anchor_rejected() -> None:
    expired = _self_signed(not_after=NOW - timedelta(days=1))
    with pytest.raises(UntrustedIssuer):
        AnchorSet((expired,)).resolve(expired)


def test_leaf_of_an_expired_anchor_rejected() -> None:
    root_key, leaf_key = (
        ec.generate_private_key(ec.SECP256R1()),
        ec.generate_private_key(ec.SECP256R1()),
    )
    root = _cert(root_key, "root", "root", root_key, ca=True, not_after=NOW - timedelta(hours=1))
    leaf = _cert(leaf_key, "leaf", "root", root_key)
    with pytest.raises(UntrustedIssuer):
        AnchorSet((root,)).resolve(leaf)


def test_non_p256_key_rejected() -> None:
    key = ec.generate_private_key(ec.SECP384R1())
    cert = _cert(
        key,
        "p384",
        "p384",
        key,
        ca=True,
        key_usage=_key_usage(digital_signature=True, key_cert_sign=True),
    )
    with pytest.raises(UntrustedIssuer):
        AnchorSet((cert,)).resolve(cert)


class _ClockAt:
    """Stand-in for ``trustlist.datetime`` whose ``now`` returns a fixed instant."""

    def __init__(self, instant: datetime) -> None:
        self._instant = instant

    def now(self, tz: tzinfo) -> datetime:
        return self._instant.astimezone(tz)

    @staticmethod
    def fromisoformat(text: str) -> datetime:
        return datetime.fromisoformat(text)


def test_real_document_signer_resolves_through_real_anchor(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The clock is set to the day the certificate was captured, inside its validity.
    monkeypatch.setattr(trustlist, "datetime", _ClockAt(datetime(2026, 8, 4, tzinfo=UTC)))
    anchor = x509.load_pem_x509_certificate(AV_ISSUER_CA_PEM.read_bytes())
    signer = x509.load_pem_x509_certificate(AV_DOCUMENT_SIGNER_PEM.read_bytes())
    with capture_logs() as logs:
        x, _ = AnchorSet((anchor,)).resolve(signer)
    assert x == AV_DOCUMENT_SIGNER_X
    fallbacks = [entry for entry in logs if entry["event"] == "key_usage_der_fallback"]
    assert fallbacks
    assert fallbacks[0]["error"]


def test_real_document_signer_rejected_after_expiry(monkeypatch: pytest.MonkeyPatch) -> None:
    one_second_late = AV_DOCUMENT_SIGNER_NOT_AFTER + timedelta(seconds=1)
    monkeypatch.setattr(trustlist, "datetime", _ClockAt(one_second_late))
    anchor = x509.load_pem_x509_certificate(AV_ISSUER_CA_PEM.read_bytes())
    signer = x509.load_pem_x509_certificate(AV_DOCUMENT_SIGNER_PEM.read_bytes())
    with pytest.raises(UntrustedIssuer):
        AnchorSet((anchor,)).resolve(signer)


def test_unreadable_key_usage_rejected() -> None:
    """A certificate whose keyUsage content the fallback cannot read is rejected."""
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca = _cert(ca_key, "CA", "CA", ca_key, ca=True)
    ds_key = ec.generate_private_key(ec.SECP256R1())
    ds = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "DS")]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "CA")]))
        .public_key(ds_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW - timedelta(days=1))
        .not_valid_after(NOW + timedelta(days=365))
        .add_extension(
            x509.UnrecognizedExtension(x509.oid.ExtensionOID.KEY_USAGE, b""), critical=True
        )
        .sign(ca_key, hashes.SHA256())
    )
    with capture_logs() as logs:
        with pytest.raises(UntrustedIssuer):
            AnchorSet((ca,)).resolve(ds)
    assert any(entry["event"] == "key_usage_unreadable" for entry in logs)


def test_real_issuer_ca_rejected() -> None:
    # https://github.com/pipe23-org/zk-age-verifier/issues/35
    ca = x509.load_pem_x509_certificate(AV_ISSUER_CA_PEM.read_bytes())
    with pytest.raises(UntrustedIssuer):
        AnchorSet((ca,)).resolve(ca)


def test_der_fallback_agrees_with_pyca() -> None:
    """_key_usage_from_tbs() must agree with cryptography's KeyUsage parse."""
    key = ec.generate_private_key(ec.SECP256R1())
    certs = [
        _cert(key, "ca", "ca", key, ca=True),
        _cert(key, "leaf", "ca", key),
        _cert(
            key,
            "both",
            "both",
            key,
            key_usage=_key_usage(digital_signature=True, key_cert_sign=True),
        ),
        _cert(key, "all-false", "ca", key, key_usage=_key_usage()),
        _cert(key, "non-critical", "ca", key, critical=False),
        _cert(key, "no-extensions", "ca", key, with_key_usage=False),
        _cert(key, "no-key-usage", "ca", key, ca=True, with_key_usage=False),
    ]
    for cert in certs:
        for bit in ("digital_signature", "key_cert_sign"):
            try:
                extension = cert.extensions.get_extension_for_class(x509.KeyUsage)
                expected = getattr(extension.value, bit)
            except x509.ExtensionNotFound:
                expected = False
            assert trustlist._key_usage_from_tbs(cert.tbs_certificate_bytes, bit) == expected


def test_committed_credential_leaf_resolves_through_committed_anchor() -> None:
    anchors = load_anchors([TrustSource(pem=str(TEST_ANCHOR_PEM))])
    leaf = x509.load_pem_x509_certificate(
        (TEST_ANCHOR_PEM.parent / "eu-av-vendored" / "leaf.pem").read_bytes()
    )
    x, _ = anchors.resolve(leaf)
    assert x == VENDORED_ISSUER_X


def test_pem_file_source(tmp_path: Path) -> None:
    anchor = _self_signed()
    pem = tmp_path / "anchor.pem"
    pem.write_bytes(anchor.public_bytes(Encoding.PEM))
    anchors = load_anchors([TrustSource(pem=str(pem))])
    assert anchors.resolve(anchor)


def test_pem_directory_source(tmp_path: Path) -> None:
    first, second = _self_signed("one"), _self_signed("two")
    (tmp_path / "one.pem").write_bytes(first.public_bytes(Encoding.PEM))
    (tmp_path / "two.pem").write_bytes(second.public_bytes(Encoding.PEM))
    (tmp_path / "notes.txt").write_text("ignored")
    anchors = load_anchors([TrustSource(pem=str(tmp_path))])
    assert len(anchors.anchors) == 2


def test_empty_anchor_set_rejected(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="no anchors"):
        load_anchors([TrustSource(pem=str(tmp_path))])


def _b64_der(cert: x509.Certificate) -> str:
    return base64.b64encode(cert.public_bytes(Encoding.DER)).decode("ascii")


_STATUS_BASE = "http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/"


_AGE_ATTESTATION = "http://trust.tech.ec.europa.eu/lists/age-verification/service-type/paa"


def _service_xml(
    cert: x509.Certificate | None, status: str | None, service_type: str | None = _AGE_ATTESTATION
) -> str:
    """One TSPService; ``None`` gives an empty certificate, or omits the status or service type."""
    status_xml = f"<ServiceStatus>{_STATUS_BASE}{status}</ServiceStatus>" if status else ""
    type_xml = (
        f"<ServiceTypeIdentifier>{service_type}</ServiceTypeIdentifier>" if service_type else ""
    )
    certificate = f"\n{_b64_der(cert)}\n" if cert is not None else ""
    return (
        "<TSPService><ServiceInformation>"
        f"{type_xml}"
        f"{status_xml}"
        "<ServiceDigitalIdentity><DigitalId>"
        f"<X509Certificate>{certificate}</X509Certificate>"
        "</DigitalId></ServiceDigitalIdentity>"
        "</ServiceInformation></TSPService>"
    )


def _etsi_xml(
    *certs: x509.Certificate,
    signer: x509.Certificate | None = None,
    history: x509.Certificate | None = None,
    empty_certificate: bool = False,
    status: str | None = "granted",
    other: tuple[x509.Certificate, str | None]
    | tuple[x509.Certificate, str | None, str | None]
    | None = None,
    next_update: str | None = None,
) -> bytes:
    """Build a minimal trusted list: one service per cert, plus optional decoys.

    ``signer`` is placed where a list's own signature certificate goes, ``history``
    where a past service version's goes, and ``other`` is one more service with its
    own status and optional service type. ``next_update`` is the inner XML of the list's
    ``NextUpdate`` element; None leaves the element out.
    """
    services = "".join(_service_xml(cert, status) for cert in certs)
    if empty_certificate:
        services += _service_xml(None, status)
    if other is not None:
        services += _service_xml(*other)
    if history is not None:
        services += (
            "<TSPService><ServiceHistory><ServiceHistoryInstance>"
            "<ServiceDigitalIdentity><DigitalId>"
            f"<X509Certificate>{_b64_der(history)}</X509Certificate>"
            "</DigitalId></ServiceDigitalIdentity>"
            "</ServiceHistoryInstance></ServiceHistory></TSPService>"
        )
    signature = ""
    if signer is not None:
        signature = (
            '<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:KeyInfo><ds:X509Data>'
            f"<ds:X509Certificate>{_b64_der(signer)}</ds:X509Certificate>"
            "</ds:X509Data></ds:KeyInfo></ds:Signature>"
        )
    scheme = (
        f"<SchemeInformation><NextUpdate>{next_update}</NextUpdate></SchemeInformation>"
        if next_update is not None
        else ""
    )
    return (
        '<TrustServiceStatusList xmlns="http://uri.etsi.org/02231/v2#">'
        f"{scheme}<TrustServiceProviderList><TrustServiceProvider><TSPServices>{services}"
        f"</TSPServices></TrustServiceProvider></TrustServiceProviderList>{signature}"
        "</TrustServiceStatusList>"
    ).encode("ascii")


def test_etsi_xml_path_source(tmp_path: Path) -> None:
    anchor = _self_signed()
    listing = tmp_path / "tsl.xml"
    listing.write_bytes(_etsi_xml(anchor))
    anchors = load_anchors([TrustSource(etsi_xml=str(listing))])
    assert anchors.resolve(anchor)


class _Closable:
    def __init__(self) -> None:
        self.closed = False

    def close(self) -> None:
        self.closed = True


@pytest.mark.parametrize(
    "target", ["http://tsl.example.net/list.xml", "https://tsl.example.net/list.xml"]
)
@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
def test_etsi_xml_redirect_refused(status: int, target: str) -> None:
    location = "https://tsl.example.org/list.xml"
    body = _Closable()
    with pytest.raises(
        ConfigError, match=re.escape(f"trust list {location} redirected ({status}) to {target}")
    ):
        trustlist._RedirectRefused().redirect_request(
            Request(location), cast(IO[bytes], body), status, "Moved", HTTPMessage(), target
        )
    assert body.closed


class _Fetch:
    """Stand-in for ``build_opener``: records the fetch, serves ``body`` or raises ``error``."""

    def __init__(self, body: bytes = b"", error: Exception | None = None) -> None:
        self.body = body
        self.error = error
        self.handlers: tuple[type[HTTPRedirectHandler], ...] = ()
        self.timeout: float | None = None
        self.read_size: int | None = None

    def __call__(self, *handlers: type[HTTPRedirectHandler]) -> "_Fetch":
        self.handlers = handlers
        return self

    def open(self, url: str, timeout: float) -> "_Fetch":
        self.timeout = timeout
        if self.error is not None:
            raise self.error
        return self

    def __enter__(self) -> "_Fetch":
        return self

    def __exit__(self, *_: object) -> None:
        return None

    def read(self, size: int) -> bytes:
        self.read_size = size
        return self.body[:size]


URL = "https://tsl.example.org/list.xml"


def test_etsi_xml_url_source(monkeypatch: pytest.MonkeyPatch) -> None:
    anchor = _self_signed()
    fetch = _Fetch(_etsi_xml(anchor))
    monkeypatch.setattr(trustlist, "build_opener", fetch)
    anchors = load_anchors([TrustSource(etsi_xml=URL)])
    assert anchors.resolve(anchor)
    assert fetch.timeout == trustlist._FETCH_TIMEOUT_SECONDS


def test_etsi_xml_url_fetched_without_following_redirects(monkeypatch: pytest.MonkeyPatch) -> None:
    fetch = _Fetch(_etsi_xml(_self_signed()))
    monkeypatch.setattr(trustlist, "build_opener", fetch)
    load_anchors([TrustSource(etsi_xml=URL)])
    assert fetch.handlers == (trustlist._RedirectRefused,)


def test_etsi_xml_url_redirect_error_reaches_the_caller(monkeypatch: pytest.MonkeyPatch) -> None:
    target = "http://tsl.example.net/list.xml"

    class _Redirecting(_Fetch):
        def open(self, url: str, timeout: float) -> "_Fetch":
            (handler,) = self.handlers
            body = cast(IO[bytes], _Closable())
            handler().redirect_request(Request(url), body, 302, "Found", HTTPMessage(), target)
            raise AssertionError("the handler let the redirect through")

    monkeypatch.setattr(trustlist, "build_opener", _Redirecting())
    with pytest.raises(ConfigError) as raised:
        load_anchors([TrustSource(etsi_xml=URL)])
    assert str(raised.value) == f"trust list {URL} redirected (302) to {target}; refusing"


def test_etsi_xml_url_that_cannot_be_fetched_is_a_config_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(trustlist, "build_opener", _Fetch(error=TimeoutError("timed out")))
    with pytest.raises(ConfigError, match="cannot fetch trust list"):
        load_anchors([TrustSource(etsi_xml=URL)])


def test_etsi_xml_url_larger_than_the_limit_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(trustlist, "build_opener", _Fetch(b"x" * 100))
    monkeypatch.setattr(trustlist, "_MAX_LIST_BYTES", 10)
    with pytest.raises(ConfigError, match="larger than 10 bytes"):
        load_anchors([TrustSource(etsi_xml=URL)])


def test_etsi_xml_url_of_exactly_the_limit_loads(monkeypatch: pytest.MonkeyPatch) -> None:
    anchor = _self_signed()
    xml = _etsi_xml(anchor)
    monkeypatch.setattr(trustlist, "build_opener", _Fetch(xml))
    monkeypatch.setattr(trustlist, "_MAX_LIST_BYTES", len(xml))
    assert load_anchors([TrustSource(etsi_xml=URL)]).resolve(anchor)


def test_etsi_xml_url_one_byte_over_the_limit_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    xml = _etsi_xml(_self_signed())
    monkeypatch.setattr(trustlist, "build_opener", _Fetch(xml))
    monkeypatch.setattr(trustlist, "_MAX_LIST_BYTES", len(xml) - 1)
    with pytest.raises(ConfigError, match=f"larger than {len(xml) - 1} bytes"):
        load_anchors([TrustSource(etsi_xml=URL)])


def test_etsi_xml_url_read_is_capped_one_byte_over_the_limit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fetch = _Fetch(_etsi_xml(_self_signed()))
    monkeypatch.setattr(trustlist, "build_opener", fetch)
    load_anchors([TrustSource(etsi_xml=URL)])
    assert fetch.read_size == trustlist._MAX_LIST_BYTES + 1


def test_etsi_xml_ignores_signer_and_history_certificates(tmp_path: Path) -> None:
    """Only certificates a service is listed under become anchors (issue #76)."""
    service = _self_signed("service")
    signer = _self_signed("list-signer")
    old_version = _self_signed("old-version")
    listing = tmp_path / "tsl.xml"
    listing.write_bytes(
        _etsi_xml(service, signer=signer, history=old_version, empty_certificate=True)
    )
    anchors = load_anchors([TrustSource(etsi_xml=str(listing))])
    assert len(anchors.anchors) == 1
    assert anchors.resolve(service)
    for ignored in (signer, old_version):
        with pytest.raises(UntrustedIssuer):
            anchors.resolve(ignored)


@pytest.mark.parametrize("status", ["withdrawn", "deprecatedatnationallevel", None])
def test_etsi_xml_skips_services_that_are_not_active(tmp_path: Path, status: str | None) -> None:
    active = _self_signed("active")
    inactive = _self_signed("inactive")
    listing = tmp_path / "tsl.xml"
    listing.write_bytes(_etsi_xml(active, other=(inactive, status)))
    with capture_logs() as logs:
        anchors = load_anchors([TrustSource(etsi_xml=str(listing))])
    assert len(anchors.anchors) == 1
    assert anchors.resolve(active)
    with pytest.raises(UntrustedIssuer):
        anchors.resolve(inactive)
    skipped = [entry for entry in logs if entry["event"] == "etsi_service_skipped"]
    assert [entry["status"] for entry in skipped] == [status or ""]


@pytest.mark.parametrize("service_type", ["http://uri.etsi.org/TrstSvc/Svctype/CA/QC", None])
def test_etsi_xml_skips_services_of_other_types(tmp_path: Path, service_type: str | None) -> None:
    provider, other = _self_signed("age attestation"), _self_signed("other type")
    listing = tmp_path / "tsl.xml"
    listing.write_bytes(_etsi_xml(provider, other=(other, "granted", service_type)))
    with capture_logs() as logs:
        anchors = load_anchors([TrustSource(etsi_xml=str(listing))])
    assert anchors.resolve(provider)
    with pytest.raises(UntrustedIssuer):
        anchors.resolve(other)
    (skipped,) = [entry for entry in logs if entry["event"] == "etsi_service_skipped"]
    assert skipped["service_type"] == (service_type or "")
    assert skipped["status"] == "granted"


def test_recognised_at_national_level_counts_as_active(tmp_path: Path) -> None:
    anchor = _self_signed()
    listing = tmp_path / "tsl.xml"
    listing.write_bytes(_etsi_xml(anchor, status="recognisedatnationallevel"))
    assert load_anchors([TrustSource(etsi_xml=str(listing))]).resolve(anchor)


def test_the_age_verification_lists_recognized_status_counts_as_active(tmp_path: Path) -> None:
    # The EU Age Verification Trusted List uses its own status URI, ending in "recognized".
    anchor = _self_signed()
    listing = tmp_path / "tsl.xml"
    listing.write_bytes(_etsi_xml(anchor, status="recognized"))
    assert load_anchors([TrustSource(etsi_xml=str(listing))]).resolve(anchor)


def test_etsi_xml_without_service_certificates_rejected(tmp_path: Path) -> None:
    listing = tmp_path / "tsl.xml"
    listing.write_bytes(_etsi_xml(signer=_self_signed("list-signer")))
    with pytest.raises(ConfigError, match="no anchors"):
        load_anchors([TrustSource(etsi_xml=str(listing))])


def test_etsi_xml_http_url_rejected() -> None:
    with pytest.raises(ConfigError, match="http"):
        load_anchors([TrustSource(etsi_xml="http://tsl.example.org/list.xml")])


@pytest.mark.usefixtures("capture_day")
def test_production_recognized_service_loaded() -> None:
    anchors = load_anchors([TrustSource(etsi_xml=str(AV_TL_PRODUCTION_XML))])
    loaded = {anchor.fingerprint(hashes.SHA256()).hex() for anchor in anchors.anchors}
    assert loaded == set(AV_TL_PRODUCTION_RECOGNIZED)


@pytest.mark.usefixtures("capture_day")
def test_acceptance_recognized_services_loaded() -> None:
    anchors = load_anchors([TrustSource(etsi_xml=str(AV_TL_ACCEPTANCE_XML))])
    assert len(anchors.anchors) == AV_TL_ACCEPTANCE_RECOGNIZED_COUNT


@pytest.mark.usefixtures("capture_day")
def test_acceptance_deprecated_service_absent() -> None:
    anchors = load_anchors([TrustSource(etsi_xml=str(AV_TL_ACCEPTANCE_XML))])
    loaded = {anchor.fingerprint(hashes.SHA256()).hex() for anchor in anchors.anchors}
    assert AV_TL_ACCEPTANCE_DEPRECATED not in loaded


@pytest.mark.usefixtures("capture_day")
def test_acceptance_list_signer_absent() -> None:
    anchors = load_anchors([TrustSource(etsi_xml=str(AV_TL_ACCEPTANCE_XML))])
    loaded = {anchor.fingerprint(hashes.SHA256()).hex() for anchor in anchors.anchors}
    assert AV_TL_ACCEPTANCE_LIST_SIGNER not in loaded


# No test states that service-history certificates are left out: the acceptance
# list holds three service-history instances and one history certificate, and
# that certificate is the one a current service is also listed under.

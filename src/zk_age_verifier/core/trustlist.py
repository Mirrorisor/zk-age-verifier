"""Trust anchors: resolve a presented DS certificate to an issuer public key.

Every configured source collapses at startup into one set of anchor
certificates. A presented certificate is accepted if it is one of those anchors
(fingerprint match) or was directly issued by one; either way its P-256 public
key coordinates are returned, the only value the trust layer feeds the proof
check. The credential's own issuer signature is validated inside the ZK proof.
This module only decides which issuer key the proof is allowed to satisfy.

An ETSI list is refused once its NextUpdate has passed. Its XML signature is checked
when the source names the certificates authorised to sign it (``etsi_xml_signers``);
the anchors are then read only from the signed content. The fork can also pin the
file's SHA-256 (``etsi_xml_sha256``). With neither, an ETSI source is trusted by its
path or URL alone, and a warning says so.
"""

import base64
import hashlib
from dataclasses import dataclass
from datetime import UTC, datetime
from http.client import HTTPMessage
from pathlib import Path
from typing import IO, NoReturn, cast
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener
from xml.etree import ElementTree

import structlog
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding

from zk_age_verifier.config import ConfigError, TrustSource
from zk_age_verifier.core.vical import describe_vical, load_vical

log = structlog.get_logger(__name__)


class UntrustedIssuer(Exception):
    """Raised when a presented certificate resolves to no trusted anchor."""


@dataclass(frozen=True)
class AnchorSet:
    """A resolved set of trust anchors.

    Attributes:
        anchors: The trusted certificates.
    """

    anchors: tuple[x509.Certificate, ...]

    def resolve(self, cert: x509.Certificate) -> tuple[int, int]:
        """Return the issuer key of a presented certificate the anchors vouch for.

        The certificate is accepted if it is itself an anchor (SHA-256
        fingerprint match) or was directly issued by one, and is within its own
        validity window in either case. An anchor accepted as the issuer must be
        within its validity window too. A presented certificate must carry a
        keyUsage extension asserting digitalSignature; an anchor accepted as the
        issuer of a chained leaf must assert keyCertSign.

        Args:
            cert: The presented DS certificate from the proof's ``msoX5chain``.

        Returns:
            The issuer P-256 public key as ``(x, y)``.

        Raises:
            UntrustedIssuer: No anchor accepts the certificate, or its key is
                not P-256.
        """
        if not self._accepts(cert):
            _log_untrusted(cert, "no anchor accepts the presented certificate")
            raise UntrustedIssuer("no anchor accepts the presented certificate")
        public_key = cert.public_key()
        if not (
            isinstance(public_key, ec.EllipticCurvePublicKey)
            and isinstance(public_key.curve, ec.SECP256R1)
        ):
            _log_untrusted(cert, "presented certificate key is not P-256")
            raise UntrustedIssuer("presented certificate key is not P-256")
        numbers = public_key.public_numbers()
        return numbers.x, numbers.y

    def _accepts(self, cert: x509.Certificate) -> bool:
        """Report whether an anchor vouches for a certificate within its validity."""
        now = datetime.now(UTC)
        if not (cert.not_valid_before_utc <= now <= cert.not_valid_after_utc):
            return False
        if not _key_usage_permits(cert, "digital_signature"):
            return False
        fingerprint = cert.fingerprint(hashes.SHA256())
        if any(fingerprint == anchor.fingerprint(hashes.SHA256()) for anchor in self.anchors):
            return True
        for anchor in self.anchors:
            if not (anchor.not_valid_before_utc <= now <= anchor.not_valid_after_utc):
                continue
            if not _key_usage_permits(anchor, "key_cert_sign"):
                continue
            try:
                cert.verify_directly_issued_by(anchor)
            except (ValueError, TypeError, InvalidSignature):
                continue
            return True
        return False


def explain_certificate(anchors: AnchorSet, cert: x509.Certificate) -> tuple[bool, list[str]]:
    """Describe, check by check, whether a presented certificate would be trusted.

    This repeats the checks ``AnchorSet.resolve`` makes, but reports every one
    instead of stopping at the first failure, so an operator can see which one
    fails. It is for diagnosis (``--check-cert``); the service itself uses
    ``resolve``.

    Args:
        anchors: The configured anchors.
        cert: The certificate to examine, as a wallet would present it.

    Returns:
        Whether ``resolve`` would accept it, and the report, one line per check.
    """
    now = datetime.now(UTC)
    fingerprint = cert.fingerprint(hashes.SHA256())
    in_window = cert.not_valid_before_utc <= now <= cert.not_valid_after_utc
    signs = _key_usage_permits(cert, "digital_signature")
    public_key = cert.public_key()
    p256 = isinstance(public_key, ec.EllipticCurvePublicKey) and isinstance(
        public_key.curve, ec.SECP256R1
    )
    is_anchor = any(
        fingerprint == anchor.fingerprint(hashes.SHA256()) for anchor in anchors.anchors
    )
    lines = [
        f"certificate: {cert.subject.rfc4514_string()}",
        f"issuer:      {cert.issuer.rfc4514_string()}",
        f"sha256:      {fingerprint.hex()}",
        f"valid {cert.not_valid_before_utc:%Y-%m-%d} to {cert.not_valid_after_utc:%Y-%m-%d}: "
        + ("ok, valid now" if in_window else "NO, not valid today"),
        "keyUsage digitalSignature: " + ("yes" if signs else "NO (missing or not asserted)"),
        "public key is P-256: " + ("yes" if p256 else "NO"),
        "is itself a configured anchor: " + ("yes" if is_anchor else "no"),
        f"configured anchors ({len(anchors.anchors)}):",
    ]
    issued = False
    for anchor in anchors.anchors:
        can_sign = _key_usage_permits(anchor, "key_cert_sign")
        current = anchor.not_valid_before_utc <= now <= anchor.not_valid_after_utc
        try:
            cert.verify_directly_issued_by(anchor)
            verdict = "signed this certificate"
            issued = issued or (can_sign and current)
        except (ValueError, TypeError, InvalidSignature) as exc:
            verdict = "did not sign it (" + (str(exc) or type(exc).__name__) + ")"
        lines.append(
            f"  - {anchor.subject.rfc4514_string()}: {verdict}; "
            + ("may sign certificates" if can_sign else "keyCertSign NOT asserted")
            + ("" if current else "; NOT valid today, so it vouches for nothing")
        )
    accepted = in_window and signs and p256 and (is_anchor or issued)
    lines.append("verdict: " + ("TRUSTED" if accepted else "NOT TRUSTED"))
    return accepted, lines


def read_certificate(path: str) -> x509.Certificate:
    """Read one certificate from a PEM, DER or base64-DER text file.

    A PEM bundle yields its first certificate. Base64-DER is the ``der_base64`` value
    of an ``untrusted_issuer`` log line pasted into a file.

    Raises:
        ConfigError: The file cannot be read or holds no certificate.
    """
    try:
        data = Path(path).read_bytes()
    except OSError as exc:
        raise ConfigError(f"cannot read certificate file {path}: {exc}") from exc
    try:
        return x509.load_pem_x509_certificates(data)[0]
    except ValueError:
        pass
    try:
        return x509.load_der_x509_certificate(data)
    except ValueError:
        pass
    try:
        text = b"".join(data.split())
        return x509.load_der_x509_certificate(base64.b64decode(text, validate=True))
    except ValueError as exc:  # binascii.Error is a ValueError
        raise ConfigError(f"{path} does not contain a PEM, DER or base64-DER certificate") from exc


def _log_untrusted(cert: x509.Certificate, reason: str) -> None:
    """Log which certificate was refused, so an operator can tell why.

    The verdict a client sees stays the bare ``untrusted-issuer``; this detail
    goes to the debug log only. It names the presented certificate and its
    SHA-256 fingerprint, which is what an operator compares against the anchors
    they configured (https://github.com/pipe23-org/zk-age-verifier/issues/76).
    """
    log.debug(
        "untrusted_issuer",
        reason=reason,
        subject=cert.subject.rfc4514_string(),
        issuer=cert.issuer.rfc4514_string(),
        sha256=cert.fingerprint(hashes.SHA256()).hex(),
        not_before=cert.not_valid_before_utc.isoformat(),
        not_after=cert.not_valid_after_utc.isoformat(),
        # The whole certificate (public information, shared by every credential the
        # signer issued), so it can be saved to a file and run through --check-cert.
        der_base64=base64.b64encode(cert.public_bytes(Encoding.DER)).decode("ascii"),
    )


def _key_usage_permits(cert: x509.Certificate, bit: str) -> bool:
    """Report whether a certificate's keyUsage extension asserts the named bit.

    A certificate carrying no keyUsage extension asserts nothing.

    Args:
        cert: The certificate to inspect.
        bit: The ``KeyUsage`` attribute name, e.g. ``"digital_signature"``.

    Returns:
        Whether the extension is present and asserts the bit.
    """
    try:
        key_usage = cert.extensions.get_extension_for_class(x509.KeyUsage)
    except x509.ExtensionNotFound:
        return False
    except ValueError as exc:
        # https://github.com/pipe23-org/zk-age-verifier/issues/35
        log.warning(
            "key_usage_der_fallback",
            subject=cert.subject.rfc4514_string(),
            error=str(exc),
        )
        try:
            return _key_usage_from_tbs(cert.tbs_certificate_bytes, bit)
        except Exception as walker_exc:
            log.warning(
                "key_usage_unreadable",
                subject=cert.subject.rfc4514_string(),
                error=str(walker_exc),
            )
            return False
    return bool(getattr(key_usage.value, bit))


# The rest of this block (both constants, _key_usage_from_tbs, _read_tlv)
# exists only while the AV PKI ships certificates whose extensions cannot be
# parsed. When issue #35 closes, delete the block and the ValueError branch in
# _key_usage_permits.

# The keyUsage extension's OID (2.5.29.15) as a complete DER OBJECT IDENTIFIER.
_KEY_USAGE_OID_DER = b"\x06\x03\x55\x1d\x0f"
# KeyUsage BIT STRING positions, per RFC 5280 section 4.2.1.3.
_KEY_USAGE_BIT_INDEX = {"digital_signature": 0, "key_cert_sign": 5}


def _key_usage_from_tbs(tbs: bytes, bit: str) -> bool:
    """Read a keyUsage bit directly from the DER of a TBSCertificate.

    Reading ``Certificate.extensions`` materialises every extension, so one
    malformed extension makes keyUsage unreachable through the normal API. This
    walk decodes only the keyUsage extension. An absent extensions block or
    keyUsage extension asserts nothing, matching the ``ExtensionNotFound``
    branch above.

    Args:
        tbs: The certificate's ``tbs_certificate_bytes``.
        bit: The ``KeyUsage`` attribute name, e.g. ``"digital_signature"``.

    Returns:
        Whether the keyUsage extension is present and asserts the bit.
    """
    _, fields, _ = _read_tlv(tbs, 0)
    offset = 0
    while offset < len(fields):
        tag, extensions, offset = _read_tlv(fields, offset)
        if tag == 0xA3:  # the [3] EXPLICIT extensions field
            break
    else:
        return False
    _, extension_list, _ = _read_tlv(extensions, 0)
    offset = 0
    while offset < len(extension_list):
        _, extension, offset = _read_tlv(extension_list, offset)
        if extension.startswith(_KEY_USAGE_OID_DER):
            break
    else:
        return False
    tag, value, after = _read_tlv(extension, len(_KEY_USAGE_OID_DER))
    if tag == 0x01:  # the critical BOOLEAN is omitted when false
        tag, value, after = _read_tlv(extension, after)
    _, bit_string, _ = _read_tlv(value, 0)
    # BIT STRING content: one octet counting unused trailing bits, then the bits
    # most significant first. DER drops trailing zero bits, so a position past
    # the end is an unasserted bit.
    bits = bit_string[1:]
    octet, position = divmod(_KEY_USAGE_BIT_INDEX[bit], 8)
    if octet >= len(bits):
        return False
    return bool(bits[octet] & (0x80 >> position))


def _read_tlv(data: bytes, offset: int) -> tuple[int, bytes, int]:
    """Read the DER element at ``offset``; return its tag, content, and end offset."""
    tag = data[offset]
    length = data[offset + 1]
    offset += 2
    if length & 0x80:
        count = length & 0x7F
        length = int.from_bytes(data[offset : offset + count], "big")
        offset += count
    return tag, data[offset : offset + length], offset + length


def load_anchors(sources: list[TrustSource]) -> AnchorSet:
    """Collapse every trust source into one anchor set.

    Args:
        sources: The configured trust sources.

    Returns:
        The combined anchor set.

    Raises:
        ConfigError: The configured sources resolve to zero anchors — an empty
            set would boot cleanly and then reject every presentation.
    """
    anchors: list[x509.Certificate] = []
    for source in sources:
        if source.pem is not None:
            anchors.extend(_load_pem(source.pem))
        elif source.etsi_lotl is not None:
            anchors.extend(_load_lotl(source))
        elif source.vical is not None:
            anchors.extend(_load_vical(source))
        else:
            anchors.extend(
                _load_etsi_xml(
                    cast(str, source.etsi_xml), source.etsi_xml_sha256, source.etsi_xml_signers
                )
            )
    if not anchors:
        raise ConfigError("trust sources resolved to no anchors; check the [trust] source paths")
    return AnchorSet(tuple(anchors))


def _load_pem(location: str) -> list[x509.Certificate]:
    """Load anchors from a PEM file or a directory of ``*.pem`` files."""
    path = Path(location)
    files = sorted(path.glob("*.pem")) if path.is_dir() else [path]
    anchors: list[x509.Certificate] = []
    for file in files:
        anchors.extend(x509.load_pem_x509_certificates(file.read_bytes()))
    return anchors


# Service statuses whose certificates are trusted, by the last segment of the status URI;
# every other status (withdrawn, deprecated, revoked, ...) is skipped, and so is a service
# with no status. "granted" and "recognisedatnationallevel" are the ETSI TS 119 612 ones
# (http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/...); "recognized" is the EU Age
# Verification Trusted List's own
# (http://trust.tech.ec.europa.eu/lists/age-verification/service-status/recognized).
_ACTIVE_SERVICE_STATUSES = frozenset({"granted", "recognisedatnationallevel", "recognized"})

# Service type of a proof-of-age attestation service on the EU Age Verification Trusted List.
_AGE_ATTESTATION_SERVICE_TYPE = (
    "http://trust.tech.ec.europa.eu/lists/age-verification/service-type/paa"
)

_FETCH_TIMEOUT_SECONDS = 30
_MAX_LIST_BYTES = 16 * 1024 * 1024


class _RedirectRefused(HTTPRedirectHandler):
    """Raises ``ConfigError`` for every redirect response, naming both addresses."""

    def redirect_request(
        self,
        req: Request,
        fp: IO[bytes],
        code: int,
        msg: str,
        headers: HTTPMessage,
        newurl: str,
    ) -> NoReturn:
        """Refuse the redirect from the requested address to ``newurl``."""
        fp.close()
        raise ConfigError(f"trust list {req.full_url} redirected ({code}) to {newurl}; refusing")


def _load_etsi_xml(
    location: str, pinned_sha256: str | None = None, signers: str | None = None
) -> list[x509.Certificate]:
    """Load the certificates of active age-attestation services from an ETSI list at a path or URL.

    Pin the file's SHA-256 with ``pinned_sha256`` to make sure it is the file the operator
    reviewed. With ``signers`` (a PEM file or a directory of ``*.pem`` files), the list's XML
    signature must verify against one of those certificates, and the anchors are read from
    the signed content only. Without it the signature is not checked and
    ``etsi_xml_signature_not_checked`` is logged. Either way a list whose ``NextUpdate`` has
    passed is refused.

    Raises:
        ConfigError: The location is an ``http`` URL. A trust list fetched
            over plain http can be replaced in transit, so only ``https``
            URLs and local file paths are accepted. Also raised when
            ``pinned_sha256`` is given and the list's SHA-256 differs, when the signer
            certificates cannot be read or the signature does not verify against any of
            them, or when the list is past its ``NextUpdate``.
    """
    data = _fetch(location)
    digest = hashlib.sha256(data).hexdigest()
    if pinned_sha256 is not None and digest != pinned_sha256.lower():
        raise ConfigError(
            f"trust list {location} has SHA-256 {digest}, not the pinned {pinned_sha256.lower()}"
        )
    if signers is None:
        log.warning("etsi_xml_signature_not_checked", location=location, sha256=digest)
        root = ElementTree.fromstring(data)
    else:
        root = _verified_list(data, _read_signers(signers), location)
    _check_next_update(root, location)
    return _service_anchors(root)


def _fetch(location: str) -> bytes:
    """Read a list from a local path or an ``https`` URL.

    Raises:
        ConfigError: The location is an ``http`` URL (a trust list fetched over plain
            http can be replaced in transit, so only ``https`` URLs and local file paths
            are accepted), or it cannot be read: no network, no such file, a redirect,
            an ``https`` list not fetched within the timeout or larger than 16 MiB.
    """
    scheme = urlsplit(location).scheme
    if scheme == "http":
        raise ConfigError(
            f"trust source url uses scheme {scheme!r}; https or a file path is required"
        )
    if scheme == "https":
        try:
            # Operator-configured startup fetch, so S310 (URL scheme audit) does not apply.
            opener = build_opener(_RedirectRefused)
            with opener.open(location, timeout=_FETCH_TIMEOUT_SECONDS) as response:  # noqa: S310
                data = bytes(response.read(_MAX_LIST_BYTES + 1))
        except OSError as exc:
            raise ConfigError(f"cannot fetch trust list {location}: {exc}") from exc
        if len(data) > _MAX_LIST_BYTES:
            raise ConfigError(f"trust list {location} is larger than {_MAX_LIST_BYTES} bytes")
        return data
    try:
        return Path(location).read_bytes()
    except OSError as exc:
        raise ConfigError(f"cannot read trust list {location}: {exc}") from exc


def _service_anchors(root: ElementTree.Element) -> list[x509.Certificate]:
    """Return the certificates of a list's active services."""
    anchors: list[x509.Certificate] = []
    # Only the certificates a service is listed under are anchors. The list's
    # own signer certificate (in ds:Signature) and the certificates of past
    # service versions (ServiceHistory) are in the same file but are not
    # anchors. https://github.com/pipe23-org/zk-age-verifier/issues/76
    for information in root.iter():
        if _local_name(information.tag) != "ServiceInformation":
            continue
        service_type = _service_field(information, "ServiceTypeIdentifier")
        status = _service_field(information, "ServiceStatus").rsplit("/", 1)[-1]
        if service_type != _AGE_ATTESTATION_SERVICE_TYPE or status not in _ACTIVE_SERVICE_STATUSES:
            log.warning("etsi_service_skipped", service_type=service_type, status=status)
            continue
        for identity in information:
            if _local_name(identity.tag) != "ServiceDigitalIdentity":
                continue
            for element in identity.iter():
                if _local_name(element.tag) == "X509Certificate" and element.text:
                    der = base64.b64decode("".join(element.text.split()))
                    anchors.append(x509.load_der_x509_certificate(der))
    return anchors


# A list's signature references its whole content, and XAdES adds one for the signing
# properties. More than a handful is not a real list.
_MAX_SIGNATURE_REFERENCES = 5
_LIST_ROOT = "TrustServiceStatusList"


def _read_signers(location: str) -> list[x509.Certificate]:
    """Read the certificates authorised to sign a list, from a PEM file or directory.

    Raises:
        ConfigError: The file or directory cannot be read, or holds no PEM certificate.
    """
    try:
        signers = _load_pem(location)
    except (OSError, ValueError) as exc:
        raise ConfigError(f"cannot read list signer certificates {location}: {exc}") from exc
    if not signers:
        raise ConfigError(f"list signer certificates {location} hold no certificate")
    return signers


def _children(element: ElementTree.Element, name: str) -> list[ElementTree.Element]:
    """Return an element's direct children with this local name."""
    return [child for child in element if _local_name(child.tag) == name]


def _signature_reference_count(data: bytes, location: str) -> int:
    """Count the references in the list's own ``SignedInfo``.

    The count only tells the verifier how many references to insist on; every one of them
    must verify, so a list cannot gain trust by adding or hiding references.

    Raises:
        ConfigError: The signature carries more references than a real list does.
    """
    signatures = _children(ElementTree.fromstring(data), "Signature")
    signed_infos = _children(signatures[0], "SignedInfo") if signatures else []
    count = len(_children(signed_infos[0], "Reference")) if signed_infos else 1
    if count > _MAX_SIGNATURE_REFERENCES:
        raise ConfigError(f"trust list {location} signature has {count} references; refusing")
    return max(count, 1)


def check_vical(location: str, signer_path: str) -> tuple[bool, list[str]]:
    """Fetch a VICAL and describe it against a signer certificate (``--check-vical``).

    Raises:
        ConfigError: The VICAL or the signer certificate cannot be read.
    """
    return describe_vical(_fetch(location), _read_signer(signer_path), location)


def _read_signer(signer_path: str) -> x509.Certificate:
    """Read the PEM certificate that is expected to sign a list.

    Raises:
        ConfigError: The file cannot be read or is not a PEM certificate.
    """
    try:
        return x509.load_pem_x509_certificate(Path(signer_path).read_bytes())
    except (OSError, ValueError) as exc:
        raise ConfigError(f"cannot read list signer certificate {signer_path}: {exc}") from exc


def _verified_list(
    data: bytes, signers: list[x509.Certificate], location: str
) -> ElementTree.Element:
    """Return the list element that a valid signature from one of ``signers`` covers.

    The anchors are read from the signed bytes the verifier returns, not from the
    downloaded file, so unsigned content added around a valid signature is never read.
    A list may name several signer certificates (a national list's pointer can carry
    more than one); the signature must verify against one of them.

    Raises:
        ConfigError: No signer certificate was given, the signature does not verify
            against any of them, or no verified reference covers the whole list. A failed
            check names each of ``signers`` that is outside its validity period.
    """
    from lxml.etree import LxmlError
    from signxml.exceptions import SignXMLException
    from signxml.verifier import SignatureConfiguration, XMLVerifier

    failure: Exception | None = None
    for signer in signers:
        try:
            references = _signature_reference_count(data, location)
            verified = XMLVerifier().verify(
                data,
                x509_cert=signer,
                expect_config=SignatureConfiguration(location="./", expect_references=references),
            )
            for result in verified if isinstance(verified, list) else [verified]:
                root = ElementTree.fromstring(result.signed_data)
                if _local_name(root.tag) == _LIST_ROOT:
                    log.info(
                        "etsi_xml_signature_verified",
                        location=location,
                        signer_sha256=signer.fingerprint(hashes.SHA256()).hex(),
                    )
                    return root
        except (SignXMLException, LxmlError, SyntaxError) as exc:
            failure = exc
            continue
        raise ConfigError(
            f"trust list {location} is signed, but no signed part covers the whole list"
        )
    if failure is None:
        raise ConfigError(f"trust list {location} names no signer certificate")
    message = "; ".join(
        [f"trust list {location} failed its signature check: {failure}", *_out_of_date(signers)]
    )
    raise ConfigError(message) from failure


def _out_of_date(signers: list[x509.Certificate]) -> list[str]:
    """One phrase per named signer certificate outside its validity period now."""
    now = datetime.now(UTC)
    phrases = []
    for signer in signers:
        subject = signer.subject.rfc4514_string()
        if now < signer.not_valid_before_utc:
            phrases.append(
                f"named signer {subject} is not valid before "
                f"{signer.not_valid_before_utc.isoformat()}"
            )
        elif now > signer.not_valid_after_utc:
            phrases.append(
                f"named signer {subject} expired {signer.not_valid_after_utc.isoformat()}"
            )
    return phrases


def _check_next_update(root: ElementTree.Element, location: str) -> None:
    """Refuse a list whose own ``NextUpdate`` time has passed.

    A list states when its next issue is due; after that moment it is stale, and a stale
    list may be an old copy replayed by someone who wants a withdrawn service trusted
    again. A list without a usable ``NextUpdate`` is accepted with a warning, because
    lists that are not meant to be updated leave it empty.

    Raises:
        ConfigError: The ``NextUpdate`` is not a date and time, or is in the past.
    """
    for element in root.iter():
        if _local_name(element.tag) != "NextUpdate":
            continue
        stamp = "".join("".join(element.itertext()).split())
        if not stamp:
            break
        try:
            due = datetime.fromisoformat(stamp)
        except ValueError as exc:
            raise ConfigError(
                f"trust list {location} has a NextUpdate that is not a date and time: {stamp!r}"
            ) from exc
        if due.tzinfo is None:
            due = due.replace(tzinfo=UTC)
        if due <= datetime.now(UTC):
            raise ConfigError(
                f"trust list {location} expired: its NextUpdate was {stamp}; fetch a current list"
            )
        return
    log.warning("etsi_xml_no_next_update", location=location)


_TSL_XML_MIME = "application/vnd.etsi.tsl+xml"
_POINTER_FIELDS = frozenset({"TSLLocation", "SchemeTerritory", "MimeType"})


def _text(element: ElementTree.Element) -> str:
    """Return an element's text with all whitespace removed."""
    return "".join("".join(element.itertext()).split())


def _tsl_pointers(
    root: ElementTree.Element,
) -> dict[str, list[tuple[str, list[x509.Certificate]]]]:
    """Read a list of trusted lists' pointers to national lists in XML form.

    Returns each territory's pointers as (location, certificates that sign that list).
    Pointers to other formats (PDF, HTML) are left out.
    """
    pointers: dict[str, list[tuple[str, list[x509.Certificate]]]] = {}
    for pointer in root.iter():
        if _local_name(pointer.tag) != "OtherTSLPointer":
            continue
        fields = {
            _local_name(child.tag): _text(child)
            for child in pointer.iter()
            if _local_name(child.tag) in _POINTER_FIELDS
        }
        territory = fields.get("SchemeTerritory", "")
        location = fields.get("TSLLocation", "")
        if fields.get("MimeType") != _TSL_XML_MIME or not territory or not location:
            continue
        certificates: list[x509.Certificate] = []
        for child in pointer.iter():
            if _local_name(child.tag) == "X509Certificate" and child.text:
                try:
                    der = base64.b64decode(_text(child))
                    certificates.append(x509.load_der_x509_certificate(der))
                except ValueError:
                    log.warning("etsi_lotl_bad_pointer_certificate", territory=territory)
        pointers.setdefault(territory.upper(), []).append((location, certificates))
    return pointers


def _load_lotl(source: TrustSource) -> list[x509.Certificate]:
    """Load anchors from the national lists a signed list of trusted lists points to.

    The list of trusted lists must be signed by ``etsi_lotl_signer``. Each chosen
    territory's national list is fetched from the address in the signed pointer and must
    be signed by one of the certificates in that same pointer, so trust passes from the
    one certificate the operator configured to each national list.

    Raises:
        ConfigError: A signature, freshness or address check fails, or a chosen territory
            has no XML list in the pointers. Nothing is loaded in part.
    """
    location = cast(str, source.etsi_lotl)
    signer = _read_signer(cast(str, source.etsi_lotl_signer))
    root = _verified_list(_fetch(location), [signer], location)
    _check_next_update(root, location)
    pointers = _tsl_pointers(root)
    anchors: list[x509.Certificate] = []
    chosen = cast(list[str], source.etsi_lotl_territories)
    for territory in sorted({t.upper() for t in chosen}):
        if territory not in pointers:
            raise ConfigError(f"list of trusted lists {location} has no XML list for {territory}")
        for national, signers in pointers[territory]:
            if urlsplit(national).scheme != "https":
                raise ConfigError(
                    f"the pointer for {territory} is not an https address: {national}"
                )
            national_root = _verified_list(_fetch(national), signers, national)
            _check_next_update(national_root, national)
            found = _service_anchors(national_root)
            log.info(
                "etsi_lotl_list_loaded",
                territory=territory,
                location=national,
                anchors=len(found),
            )
            anchors.extend(found)
    return anchors


def _load_vical(source: TrustSource) -> list[x509.Certificate]:
    """Load issuer roots from a VICAL, signed by ``vical_signer`` or a certificate it issued.

    Raises:
        ConfigError: The VICAL cannot be read, is not trusted, has expired or lists no
            matching issuer.
    """
    location = cast(str, source.vical)
    return load_vical(
        _fetch(location),
        _read_signer(cast(str, source.vical_signer)),
        cast(list[str], source.vical_doc_types),
        source.vical_countries,
        location,
    )


def _service_field(information: ElementTree.Element, name: str) -> str:
    """Return the text of a service's ``name`` child without whitespace, or ``""``."""
    for child in information:
        if _local_name(child.tag) == name:
            return "".join((child.text or "").split())
    return ""


def _local_name(tag: str) -> str:
    """Return an XML tag without its ``{namespace}`` prefix."""
    return tag.rsplit("}", 1)[-1]

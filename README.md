# zk-age-verifier

zk-age-verifier is a verifier service for EU age verification, accepting Longfellow
zero-knowledge proofs over mdoc through the W3C Digital Credentials API. It
runs as a sidecar HTTP service beside a consumer backend. A verified verdict contains one
boolean per requested check. The service has no authentication and is intended to be
reachable only from the consumer backend, not the browser or internet. It is experimental
and unstable.

> **Fork notice.** This is a fork of
> [pipe23-org/zk-age-verifier](https://github.com/pipe23-org/zk-age-verifier)
> (Apache-2.0, copyright Nathan Schepers), kept so that
> [Mirrorisor/age-gate](https://github.com/Mirrorisor/age-gate) can run a version it controls.
> Upstream has since taken the refused-certificate log line (#77, in 0.5.0) and the
> active-service trust-list loader (#78), then age-attestation services only (#88), the
> issuing anchor's validity (#92) and signed lists with `NextUpdate` checks
> (`etsi_xml_signers`, #94); this fork is merged with all of them. Still fork-only: the
> refused certificate as `der_base64` and `--check-cert`; `etsi_lotl` (the EU list of
> trusted lists) and `etsi_xml_sha256`; `vical` issuer lists (ISO/IEC 18013-5 Annex C) and `--check-vical`;
> several credential kinds in one service with the holder choosing (`eu-av`, `iso-mdl`,
> `photo-id`, `google-id-pass`);
> and a test that pins the clock for the expired real test certificate.
> Everything else is upstream's work. Security fixes upstream must be merged here by hand.

[![CI](https://github.com/pipe23-org/zk-age-verifier/actions/workflows/ci.yml/badge.svg)](https://github.com/pipe23-org/zk-age-verifier/actions/workflows/ci.yml)
[![Docs](https://app.readthedocs.org/projects/zk-age-verifier/badge/?version=stable)](https://zk-age-verifier.readthedocs.io/en/stable/)
[![PyPI](https://img.shields.io/pypi/v/zk-age-verifier)](https://pypi.org/project/zk-age-verifier/)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)

## Installation

```
pip install zk-age-verifier
uv add zk-age-verifier
docker pull ghcr.io/pipe23-org/zk-age-verifier:latest
```

## Usage

The verifier needs a configured origin and at least one trust source.

```toml
[service]
expected_origin = "https://av.example"

[[trust.sources]]
pem = "/etc/zk-age-verifier/anchors"
```

```
python -m zk_age_verifier --config config.toml
```

`POST /sessions` opens a session and returns the `navigator.credentials.get()` argument
under `transports.dc`.

```
$ curl -X POST http://127.0.0.1:8000/sessions \
    -H 'content-type: application/json' -d '{"checks": ["age_over_18"]}'
{"session_id": "tmcdOPmo7oCgd4AmmMFyYg",
 "transports": {"dc": {"digital": {"requests": [{"protocol": "org-iso-mdoc",
   "data": {"deviceRequest": "omd2ZXJzaW9u…", "encryptionInfo": "gmVkY2FwaaJ…"}}]},
   "mediation": "required"}},
 "expires_at": "2026-07-20T09:34:22.089682Z"}
```

The consumer backend relays the wallet response to `POST /sessions/{session_id}/presentation`. A
verified and a failed verification both return 200.

```
POST /sessions/{session_id}/presentation
{"response": "<wallet response, base64url>"}

{"state": "verified", "result": {"age_over_18": true}, "verified_at": "<iso8601>"}
{"state": "failed", "reason": "decrypt-failed"}
```

`GET /health` returns `{"status": "ok", "zk_age_verifier": "0.5.0", "pylongfellow": "0.8.0",
"engine": "google-cpp", "ref": null}` while the process is up.

`GET /debug/transcript/{session_id}` returns the transcript inputs stored for a session — the
origin and the `encryptionInfo` string — with the handover hash and session-transcript bytes
reconstructed from them, hex-encoded. It is a development route, unauthenticated like the rest
of the service.

## Configuration

The verifier reads a TOML file with two tables, `[service]` and `[trust]`, passed with
`--config`. Scalar values can be overridden with environment variables.

### [service]

- `expected_origin` (required) — the origin the service accepts presentations for, a bare
  `scheme://host[:port]`. The origin is hashed into the presentation transcript, so it must
  correspond to the origin that the presentation asserts.
- `pylongfellow.backend` (default `google-cpp`) — the proof engine, see
  [Proof engine](#proof-engine).
- `session_ttl_seconds` (default `300`) — seconds a session stays usable after creation.
- `session_cap` (default `1000`) — maximum live sessions; session creation is rejected at
  the cap. Expired sessions are swept before the cap is enforced.
- `timestamp_skew_seconds` (default `300`) — allowed difference in either direction between
  the proof timestamp and the verifier clock.
- `cors_allowed_origins` (default empty) — origins granted cross-origin access to the API.
  An empty list sends no CORS headers.
- `credential` (default `eu-av`) — the kind of credential this service accepts: `eu-av` for the
  EU age-verification credential (doctype `eu.europa.ec.av.1`), or `iso-mdl` for an ISO/IEC
  18013-5 mobile driving licence (doctype `org.iso.18013.5.1.mDL`, claims in the
  `org.iso.18013.5.1` namespace). Two passport-based kinds are also known: `photo-id` (ISO/IEC
  23220 Photo ID) and `google-id-pass` (Google Wallet ID pass); see
  [Compatibility](docs/compatibility.md). To accept several, give a list: `credential = ["eu-av",
  "iso-mdl", "photo-id"]`. The request then asks for any one of them (an ISO/IEC 18013-5 second-edition
  use case with one document set per kind), and the holder chooses which document to show
  from those they hold. The check is still
  exactly `age_over_18`. A licence is only accepted if its issuer's
  certificate chains to a `[trust]` anchor you configured, so an `iso-mdl` service needs the
  licence issuer's root, not the EU one.
- `log_level` (default `info`) — the threshold below which log events are dropped, one of
  `debug`, `info`, `warning`, `error`. Debug output includes the subject, issuer, validity
  dates, and SHA-256 fingerprint of the certificate a refused presentation supplied, and the whole
  certificate as `der_base64` (fork), for `--check-cert`.

### [trust]

`[[trust.sources]]` entries form a non-empty list. Each entry sets exactly one of `pem`, `etsi_xml`, `etsi_lotl`
or `vical`:

- `pem` — a PEM file, or a directory whose `*.pem` files are all loaded.
- `etsi_xml` — an ETSI trusted list, path or URL. An `https` URL that answers with a
  redirect fails startup. The certificates in the `ServiceDigitalIdentity` of each active
  age-attestation service become anchors. An age-attestation service has the service type
  `http://trust.tech.ec.europa.eu/lists/age-verification/service-type/paa` (EU Age
  Verification Trusted List). Active statuses are `granted` and `recognisedatnationallevel`
  (ETSI TS 119 612) and `recognized` (EU Age Verification Trusted List). A service of any
  other type or status is skipped and logged as `etsi_service_skipped` with its service type
  and status. A list whose `NextUpdate` has passed is refused. The `NextUpdate` is checked
  when the service starts. A list without a `NextUpdate` loads with an
  `etsi_xml_no_next_update` warning.
  - `etsi_xml_signers` (optional) — a PEM file or a directory of `*.pem` files holding the
    certificates authorised to sign the list. An empty value fails startup. The list's XML
    signature must verify against one of these certificates, or startup fails. Anchors are
    read only from the signed content of the list. For the EU Age Verification Trusted
    List, the authorised certificates are the signing certificates of the EU/EEA list of
    trusted lists (LOTL). The list also names them in its `PointersToOtherTSL`.
    Certificates copied from there come from the list under check. The acceptance (test)
    list is signed by a certificate outside the LOTL set. Loading the acceptance list
    requires that certificate in `etsi_xml_signers`. Without `etsi_xml_signers`, the list
    loads without a signature check. The `etsi_xml_signature_not_checked` warning is
    logged in that case.
  - `etsi_xml_sha256` (optional, fork only) — the SHA-256 of the file you reviewed, in hex.
    Any other content is refused. The `etsi_xml_signature_not_checked` warning shows the
    digest to pin.
- `etsi_lotl` — a signed ETSI list of trusted lists (path or URL), such as the EU's
  `https://ec.europa.eu/tools/lotl/eu-lotl.xml`. It needs two more keys:
  - `etsi_lotl_signer` — a PEM file holding the certificate that signs the list of trusted
    lists. Get it from a source you trust (the EU publishes the signing certificates in the
    Official Journal); the service logs the certificate's SHA-256 fingerprint when it
    verifies, so you can compare. The list's XML signature must verify against it.
  - `etsi_lotl_territories` — the two-letter country codes whose national lists to load,
    for example `["EE", "LV"]`. Only these are fetched.

  Each chosen national list is fetched (over https only) from the address in the signed
  pointer, and its signature must verify against one of the certificates in that same
  pointer. Its services become anchors under the same type and status rules as `etsi_xml`, so
  only age-attestation services count (national eIDAS lists do not list such services today). If any
  chosen list is missing, unsigned, wrongly signed or past its `NextUpdate`, startup stops;
  nothing is loaded in part.
- `vical` — a VICAL (path or URL): the signed CBOR list of issuer root certificates (IACAs)
  that mobile driving licence programmes publish (ISO/IEC 18013-5 Annex C), such as AAMVA's
  for US states or, when available, the one Austroads is preparing for Australia. It needs:
  - `vical_signer` — a PEM file holding the VICAL signer's certificate, or the certificate
    that issued it (the provider's VICAL root). The list's COSE signature must come from the
    certificate in its `x5chain` header, and that certificate must be this one or be issued
    directly by it (then marked with the VICAL signer extended key usage `1.0.18013.5.1.8`),
    and be valid today. ES256, ES384 and ES512 are accepted, each only with
    its own curve (P-256, P-384, P-521).
  - `vical_doc_types` — the document types whose issuers to trust, for example
    `["org.iso.18013.5.1.mDL"]`. An issuer listed only for other types is not loaded.
  - `vical_countries` (optional) — two-letter `issuingCountry` codes, for example `["AU"]`.

  A VICAL past its `nextUpdate` or `notAfter` is refused, and so is one that lists no issuer
  for the chosen types and countries; one without a `nextUpdate` loads with a
  `vical_no_next_update` warning. An issuer entry whose certificate cannot be read is
  skipped with a `vical_bad_certificate` warning, and one whose certificate is not valid
  today with `vical_certificate_not_valid_now`. Loaded issuers vouch for every credential
  kind the service accepts, so give a VICAL source only the document types you mean to
  accept.

Every listed anchor is authorized to vouch for age credentials. Sources that resolve to
zero anchors fail startup.

### Checking why a certificate is not trusted

A failed check says `untrusted-issuer` and the service logs which certificate it refused,
including its subject, issuer, fingerprint and the whole certificate as `der_base64`. To test a
certificate without a phone or a running service, save it as a PEM, DER or base64-DER text
file (paste the `der_base64` value from the log into a file) and ask the configuration
directly:

```
zk-age-verifier --config config.toml --check-cert document-signer.pem
```

It prints the certificate's name, issuer and SHA-256 fingerprint, then each check in turn
(validity today, `keyUsage` `digitalSignature`, a P-256 key, whether it is a configured anchor
or which anchor signed it and whether that anchor may sign certificates) and ends with
`verdict: TRUSTED` or `verdict: NOT TRUSTED`. It never starts the service. The exit status is
0 if trusted, 1 if not, and 2 if the configuration or the file could not be read.

### Checking a VICAL before trusting it

Before adding a `vical` trust source, look at the list itself:

```
zk-age-verifier --check-vical vical.cbor --vical-signer vical-root.pem
```

`--check-vical` takes a path or an https URL, and `--vical-signer` the certificate you would
put in `vical_signer`. No configuration file is needed. It prints the signer's name, validity
and SHA-256 fingerprint, whether the signer is that certificate or a VICAL signer it issued,
whether the signature verifies, the provider, issue number and date, the `nextUpdate` and
`notAfter` dates, and then every listed issuer with its country, authority, document types,
certificate name and expiry (marked `NOT VALID TODAY` when it is not). Nothing is filtered by
document type or country here. It ends with `TRUSTED` or `NOT TRUSTED`; if the signature
does not check out, nothing from the list is shown. The exit status is 0 if trusted, 1 if
not, and 2 if the list or the signer file could not be read.

See [docs/troubleshooting.md](docs/troubleshooting.md) for what each log line means and how to
read the `--check-cert` result, and [docs/compatibility.md](docs/compatibility.md) for which
credentials and wallets work today.

### Environment variables

`ZK_AGE_VERIFIER_SECTION__KEY` overrides a scalar value: `ZK_AGE_VERIFIER_` is the prefix
and `__` separates nesting levels, so `ZK_AGE_VERIFIER_SERVICE__PYLONGFELLOW__BACKEND`
overrides `pylongfellow.backend` under `[service]`.

Lists and tables cannot be set from the environment and must be written in the TOML file.

`LOG_FORMAT=console` switches log output from JSON lines to console rendering. It is read
from the environment only and takes no prefix.

### Proof engine

The `pylongfellow.backend` key selects the proof engine the service verifies with.
Registry names: `google-cpp` (the C++ implementation in longfellow-zk/longfellow-zk),
`isrg-rust` (abetterinternet/zk-cred-longfellow), `lf-rust` (the Rust implementation in
longfellow-zk/longfellow-zk). All three ship in the default pylongfellow install. An unknown
or unbuilt name fails startup.

Open issues on [pylongfellow](https://github.com/pipe23-org/pylongfellow) detail any known
problems with these backends.

## Documentation

Full documentation: https://zk-age-verifier.readthedocs.io/

## Development

```
uv sync
uv run pytest
uv run ruff check
uv run ruff format --check
uv run mypy
```

`make test-live` runs the suite against a running server over HTTP. `make test-container`
runs it against the built container image.

## Status

You should not rely on this code.

- No rate limiting.
- The session store is in-process.
- The proof is verified against an empty device-namespace map; the ZK response format carries
  no field holding the map the wallet signed.
- The signature of an `etsi_xml` trusted list is verified only when `etsi_xml_signers` is set.
- Log output at info level can contain text supplied by the presenter.

## License

Apache-2.0.

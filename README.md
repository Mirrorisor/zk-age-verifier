# zk-age-verifier

zk-age-verifier is a verifier service for EU age verification, accepting Longfellow
zero-knowledge proofs over mdoc through the W3C Digital Credentials API. It
runs as a sidecar HTTP service beside a consumer backend. A verified verdict contains one
boolean per requested check. The service has no authentication and is intended to be
reachable only from the consumer backend, not the browser or internet. It is experimental
and unstable.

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
- `log_level` (default `info`) — the threshold below which log events are dropped, one of
  `debug`, `info`, `warning`, `error`. Debug output includes the subject, issuer, validity
  dates, and SHA-256 fingerprint of the certificate a refused presentation supplied.

### [trust]

`[[trust.sources]]` entries form a non-empty list. Each entry sets exactly one of:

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

Every listed anchor is authorized to vouch for age credentials. Sources that resolve to
zero anchors fail startup.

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

# Changelog

## Unreleased (fork)

- Fork: merged upstream #92 to #96. The fork's `etsi_xml_signer` (one certificate) is replaced by upstream's `etsi_xml_signers` (a PEM file or directory of authorised signers); configs that used `etsi_xml_signer` must rename it. The `etsi_xml_not_pinned` warning is replaced by upstream's `etsi_xml_signature_not_checked`, which still carries the file's SHA-256 for pinning with the fork's `etsi_xml_sha256`.
- Fork only: the image installs Debian's security updates when built, so fixes published after the pinned base image (such as libpam CVE-2025-6020, found by the weekly Audit) are included.
- Fork only: the image is now built on a pinned `python:3.11-slim-bookworm` (3.11.18) and no longer ships pip, setuptools or wheel, whose vendored packages had known vulnerabilities (jaraco.context CVE-2026-23949, wheel CVE-2026-24049); the service never used them. A new `Audit` workflow runs pip-audit on the locked runtime dependencies and Trivy on the built image on every push and weekly, failing on a fixable high or critical finding.
- Fork only: `--check-vical VICAL --vical-signer PEM` checks a VICAL (path or https URL) without a configuration or a running service. It reports each check (signer, signature, `nextUpdate`, `notAfter`), the provider and issue, and every listed issuer with its country, authority, document types and expiry, then `TRUSTED` or `NOT TRUSTED` (exit 0, 1, or 2 if a file cannot be read). `--config` is now only required to serve or for `--check-cert`.
- Fork only: a VICAL signer issued by the configured `vical_signer` must carry the VICAL signer extended key usage (`1.0.18013.5.1.8`), so no other certificate from the same root can sign a VICAL. A signer configured directly is trusted as it is.
- Fork only: a `vical` trust source loads issuer root certificates (IACAs) from a VICAL, the signed issuer list of ISO/IEC 18013-5 Annex C that mobile driving licence programmes publish (AAMVA today; Austroads is preparing one for Australia). The COSE_Sign1 signature must come from the certificate in `vical_signer` or one it issued directly, the list must not be past its `nextUpdate` or `notAfter`, and only issuers listed for `vical_doc_types` (and, if set, `vical_countries`) load.
- Fork only: a VICAL whose header names an algorithm for another curve than the signer key's is refused; listed issuer certificates that are not valid today are skipped (`vical_certificate_not_valid_now`), and a VICAL without `nextUpdate` logs `vical_no_next_update`.
- Fork only: merged upstream 0.5.0 (pylongfellow 0.8.0, `log_level`, the real EU Age Verification Trusted Lists as test data). The `untrusted_issuer` event is now logged at debug level, as upstream; set `log_level = "debug"` to see it. The fork still adds the refused certificate as `der_base64`.
- Fork only: an `etsi_xml` trust source now also trusts services whose status is `recognized`, the status the EU Age Verification Trusted List uses (`http://trust.tech.ec.europa.eu/lists/age-verification/service-status/recognized`). Before, only the ETSI statuses `granted` and `recognisedatnationallevel` counted, so a real EU Age Verification list loaded no anchors. Upstream's four expected-fail tests for #76 on the real lists now pass and are plain tests.
- Fork only: two passport-based credential kinds can be listed in `credential`: `photo-id` (ISO/IEC 23220 Photo ID, doctype `org.iso.23220.photoid.1`, claims in `org.iso.23220.1`) and `google-id-pass` (Google Wallet ID pass, doctype `com.google.wallet.idcard.1`, claims in `org.iso.18013.5.1`). Values as in Multipaz's document types. Neither is tested with a wallet yet.
- Fork only: with several credential kinds, the offer is now one `DeviceRequest` with a document request per kind and a `deviceRequestInfo` use case (ISO/IEC 18013-5 second edition) whose document sets each name one of them, so the holder chooses which document to show. Before, each kind was a separate Digital Credentials request entry and Multipaz offered only the first one the holder could answer.
- Fork only: `[service] credential` also takes a list, such as `["eu-av", "iso-mdl"]`, so one service accepts either kind. The offer carries one Digital Credentials request entry per kind, all sharing the session's `EncryptionInfo`; the response's doctype picks the profile the proof is checked against. A single name works as before.
- Fork only: an `etsi_lotl` trust source loads a signed ETSI list of trusted lists (such as the EU's) and, for the two-letter territories named in `etsi_lotl_territories`, fetches each national list over https from the address in the signed pointer. The list of trusted lists must verify against the certificate in `etsi_lotl_signer`; each national list must verify against a certificate in its own pointer and must not be past its `NextUpdate`. Any failure stops startup; nothing is loaded in part.
- Fork only: an `etsi_xml` trust source (signed or not) is refused at startup once the list's own `NextUpdate` time has passed, because a stale list may be an old copy replayed to trust a withdrawn service. A list with no usable `NextUpdate` loads, with an `etsi_xml_no_next_update` warning.
- Fork only: an `etsi_xml` trust source takes an optional `etsi_xml_signer`, a PEM file holding the certificate that signs the list. The list's XML signature must verify against exactly that certificate, and the anchors are read from the signed bytes the verifier returns, never from the downloaded file. A missing, wrong, tampered or partial signature stops startup. New dependency: `signxml`.
- Fork only: `[service] credential` chooses the credential kind the service asks for and accepts: `eu-av` (default, unchanged) or `iso-mdl`, an ISO/IEC 18013-5 mobile driving licence. The doctype and the claim namespace are now separate values, because for a licence they differ. An integration test proves a licence with the real prover and verifier. The default behaviour is unchanged.
- Fork only: added `docs/troubleshooting.md`, covering `untrusted-issuer`, the `--check-cert` output and the service's warning log lines.
- Fork only: the `untrusted_issuer` log line now carries the refused certificate as `der_base64`, and `--check-cert` also reads base64-DER text, so a failed check can be explained offline by pasting the logged value into a file. A test builds a certificate with serial number 0 (like the Multipaz TEST IACA) and fails if a `cryptography` upgrade stops loading such anchors.
- Fork only: `--check-cert CERT` tests a PEM or DER certificate against the configured trust anchors and prints each check (validity, keyUsage, key type, which anchor signed it) and a TRUSTED / NOT TRUSTED verdict, without starting the service.
- Fork only: an `etsi_xml` trust source skips services whose status is not `granted` or `recognisedatnationallevel`, and accepts an optional `etsi_xml_sha256` that refuses a list with different content. Without the pin, the service logs `etsi_xml_not_pinned` with the digest ([#76](https://github.com/pipe23-org/zk-age-verifier/issues/76)).
- Fork only: an `etsi_xml` trust source now takes only certificates listed under a service's `ServiceDigitalIdentity`. Before, every certificate in the file became an anchor, including the list's own signer and past service versions. The list's signature is still not verified ([#76](https://github.com/pipe23-org/zk-age-verifier/issues/76)).
- Fork only: `test_real_document_signer_resolves_through_real_anchor` pins the clock, because the real document-signer test certificate expired on 2026-09-24. Added a fork notice to the README.

## Unreleased

- **BACKWARDS INCOMPATIBLE:** An `etsi_xml` list whose `NextUpdate` has passed is now refused when the service starts, where the `NextUpdate` was not read (#94).
- **BACKWARDS INCOMPATIBLE:** An `etsi_xml` trust source at an `https` URL now fails startup on a redirect response, naming the configured address and the redirect target, where the redirect was followed (#97).
- **BACKWARDS INCOMPATIBLE:** A trust anchor outside its own validity period no longer vouches for the certificates it issued, where only the presented certificate's dates were checked (#92).
- **BACKWARDS INCOMPATIBLE:** An `etsi_xml` trust source now takes anchors only from services of type `http://trust.tech.ec.europa.eu/lists/age-verification/service-type/paa`, where it took them from services of every type (#88).
- An `https` trust list is now fetched with a 30-second timeout on connecting and on each read of the response, where the fetch had no timeout. A server that keeps sending within that timeout is not cut off (#98).
- An `https` trust list larger than 16 MiB is now refused at startup, where it was read whole (#98).
- An `https` trust list that cannot be fetched now fails startup with a `ConfigError` naming the location, where the network error was raised unchanged (#98).
- Added `etsi_xml_signers` to an `etsi_xml` trust source, a PEM file or a directory of `*.pem` files holding the certificates authorised to sign the list. An empty value fails startup (#94, #97).
- With `etsi_xml_signers` set, an `etsi_xml` list now loads only when its XML signature verifies against one of those certificates, where the signature was not checked. A failed check names each of those certificates that is outside its validity period (#94, #97).
- With `etsi_xml_signers` set, anchors are now read only from the signed content of the list, where they were read from the whole file (#94).
- An `etsi_xml` list without `etsi_xml_signers` now logs an `etsi_xml_signature_not_checked` warning at startup (#94).
- An `etsi_xml` list without a `NextUpdate` now logs an `etsi_xml_no_next_update` warning at startup (#94).
- Added the dependency `signxml>=5.3` (#94, #97).
- The `etsi_service_skipped` log line now includes the service type (#88).
- An `etsi_xml` trust source now takes as anchors only the certificates in the `ServiceDigitalIdentity` of services with status `granted`, `recognisedatnationallevel` or `recognized`, where it took every certificate in the file (#78).

## 0.5.0 - 2026-11-15

- Bumped pylongfellow from 0.5.2 to 0.8.0 (#84).
- `pylongfellow.backend` now accepts `lf-rust`, the backend pylongfellow 0.8.0 added (#84).
- An `untrusted-issuer` failure now logs an `untrusted_issuer` debug event naming the presented certificate (subject, issuer, validity, SHA-256 fingerprint) and why it was refused. Previously nothing identified the refused certificate. The verdict returned to the client is unchanged (#77, #86).
- Configuration file table and key names are matched case-sensitively; environment variable names are not. Previously the TOML source relied on pydantic-settings' default, which pydantic-settings 2.15 changed to case-insensitive for top-level tables (#59).
- `[service]` gains `log_level` (default `info`; env `ZK_AGE_VERIFIER_SERVICE__LOG_LEVEL`), the threshold below which log events are dropped, one of `debug`, `info`, `warning`, `error`. The threshold was fixed at `info`. Any other value fails startup (#86).

## 0.4.0 - 2026-08-08

- Workaround for the malformed IACA and DS certificates, see
  [#35](https://github.com/pipe23-org/zk-age-verifier/issues/35).
- Bumped the demo compose's traefik to v3.7.
- Renamed the `[service]` key `backend` to `pylongfellow.backend`.
- Bumped pylongfellow to 0.5.1 (#47).
- Bumped pylongfellow to 0.5.2; the requirement is now the exact version `==0.5.2`,
  replacing the `>=0.5.1,<0.6` range (#48).
- add version strings to example page.

## 0.3.0 - 2026-08-03

Dependency and documentation release. The release carries the corrected README to the
PyPI project page.

- pylongfellow 0.5: the requirement is now `>=0.5.0,<0.6` and the service and test code
  use the 0.5 API. The service's HTTP surface is unchanged.
- The container image now installs fastapi 0.140.13, up from 0.139.2. The `fastapi`
  requirement is unconstrained, so this bump moves the locked build only
  ([#27](https://github.com/pipe23-org/zk-age-verifier/pull/27)).
- The `Documentation` project URL now points at
  `https://zk-age-verifier.readthedocs.io/en/stable/`, replacing the Read the Docs root, which
  serves the `latest` build of `main`
  ([#29](https://github.com/pipe23-org/zk-age-verifier/pull/29)).

## 0.2.0 - 2026-07-30

- pylongfellow 0.4.0: both verifier backends ship in the default install.
- `[service]` gains `backend` (default `google-cpp`; env
  `ZK_AGE_VERIFIER_SERVICE__BACKEND`), the pylongfellow backend the service verifies
  with. Unknown or unbuilt names fail startup. Per-backend scope: `docs/backends.md`.
- `ZkDocument` gains `device_name_spaces_bytes: bytes | None`; where `None`, the service
  supplies the empty device-namespace map to the verifier as a stated assumption
  ([pipe23-org/pylongfellow#29](https://github.com/pipe23-org/pylongfellow/issues/29)).
- In-process integration tests run against both verifier backends; the presenter's
  prover stays fixed. A new test verifies the vendored upstream example proof with both
  backends, isrg-rust under the assumed empty map; input provenance in
  `tests/data/README.md`.
- Ported to the pylongfellow 0.3 client API: one `Pylongfellow(backend="google-cpp")`
  binds the backend at startup, `load_circuit` returns a handle, and `prove`/`verify`
  are methods on the client. The module-level `mdoc.prove`/`mdoc.verify` calls and the
  `mdoc.ZkSpec` type are gone; the service imports no backend-specific symbols.
- The circuit ships as package data (`src/zk_age_verifier/circuits/v7-1attr.circuit`
  with a sidecar record) and is loaded at startup, replacing generate-on-first-run.
  The loader checks the blob against the sidecar `byte_sha256` and the sidecar spec
  against the pinned system, version, and attribute count; the backend re-validates the
  circuit hash at load.
- Removed `circuit_cache_dir` from `[service]` config, the `XDG_CACHE_HOME` default, the
  container cache directory and volume, and the Makefile cache-volume machinery. No
  writable cache directory is needed.

## 0.1.2 - 2026-07-24

- `scripts/generate_credentials.py` builds its constructed entries through
  `pylongfellow.mdoc.create_credential` and `create_certificate`, and validates the
  `DeviceAuthentication` encoding against the vendored credential through
  `verify_device_authentication`; the local COSE, certificate, and mdoc-assembly helpers
  moved to pylongfellow 0.2.3 and are deleted here
  ([#20](https://github.com/pipe23-org/zk-age-verifier/pull/20)).
- The presenter re-signs each session's transcript through
  `pylongfellow.mdoc.sign_device_authentication`
  ([#20](https://github.com/pipe23-org/zk-age-verifier/pull/20)).
- pylongfellow pin bumped to `>=0.2.3,<0.3`; credential fixtures regenerated
  ([#20](https://github.com/pipe23-org/zk-age-verifier/pull/20)).

## 0.1.1 - 2026-07-23

- The OpenAPI descriptions of `createSession` and `submitPresentation` now state the
  service contract only; wording that described the consumer's page was removed from the
  served schema, docstrings, README, and docs
  ([#18](https://github.com/pipe23-org/zk-age-verifier/pull/18)).
- A tagged release now creates a GitHub Release with this file's section as notes, after
  the published package is verified to install and import
  ([#19](https://github.com/pipe23-org/zk-age-verifier/pull/19)).

## 0.1.0 - 2026-07-23

Initial release. zk-age-verifier verifies Longfellow zero-knowledge proofs over mdoc,
presented through the W3C Digital Credentials API, and runs as a sidecar HTTP service
beside a consumer backend.

- **Fail-closed verification** — malformed presentation input produces a failed verdict,
  not an HTTP 500 ([#14](https://github.com/pipe23-org/zk-age-verifier/pull/14)).
- **Trust-source schemes** — ETSI trusted-list sources accept only https URLs or file
  paths ([#15](https://github.com/pipe23-org/zk-age-verifier/pull/15)).
- **Document Signer key usage** — the presented Document Signer certificate must carry
  keyUsage with digitalSignature; acceptance through a configured anchor requires
  keyCertSign on the anchor certificate
  ([#16](https://github.com/pipe23-org/zk-age-verifier/pull/16)).
- **Trust-source scope** — the README and configuration reference document that all
  configured trust sources merge into one anchor set, and that the source list must
  contain only anchors intended to vouch for age credentials
  ([#16](https://github.com/pipe23-org/zk-age-verifier/pull/16)).

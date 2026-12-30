# Changelog

All notable changes to this project will be documented in this file.

## [Unreleased]

### :boom: Breaking changes

The public API is source and binary compatible for callers, but some behaviors have changed:

- The client builder is now single-use: a second call to `build()`, even after a failed one, throws
  `IllegalStateException`. Create a new builder for every authentication.
- When authenticating with a password, a server asking for more than 1,000,000 iterations is now
  rejected with `ScramParseException` in `serverFirstMessage()`. Use `maxIterationCount(int)` to change
  the limit. Salted passwords and client/server keys are not affected.
- Likewise, a server asking for fewer than 4096 iterations is now rejected. If your server is configured
  with a lower count (e.g. `scram_iterations` in PostgreSQL), increase it and set the password again, or
  use `minIterationCount(int)` to change the limit.
- A failure while processing a server message or creating the client-final-message is now terminal for
  the `ScramClient`: later calls throw `IllegalStateException`. Passing a null or empty message still
  throws `IllegalArgumentException` and does not invalidate the client.

If you are upgrading from 3.2.x, also note these changes, both made in 3.3:

- `build()` throws `MechanismNegotiationException`, which is not an `IllegalArgumentException`, when no
  usable mechanism was advertised. Review any code that catches `IllegalArgumentException` around it.
- `clientFinalMessage()` throws `ScramInterruptedException`, an unchecked exception, if the thread is
  interrupted while the password is being salted.

### :lock: Security

- Limit the iteration count accepted from the server. A malicious server could ask for a very large
  count and keep the client busy for minutes or, in 3.3 and 3.4, forever, because the loop never ended
  when the count was `Integer.MAX_VALUE`. All previous 3.x versions are affected. If you can not
  upgrade, check `ServerFirstMessage.getIterationCount()` before calling `clientFinalMessage()`.
- Reject iteration counts lower than 4096 by default. A malicious server could ask for a single iteration
  to make it much cheaper to guess the password offline from the client proof.
- Do not allow retrying `serverFinalMessage()` after it fails. In 3.4 the keys were already wiped at
  that point, so the server signature checked by a second call could not be trusted.
- Copy the password, salted password and client/server keys in the client builder. Previously, clearing
  the original arrays also cleared the credentials of a client built afterwards, so its check of the
  server signature could not be trusted.
- Wipe the credentials when `build()` or `serverFirstMessage()` fails, and wipe the normalized copy of
  the password after computing the salted password.
- Do not include characters of the password in the exceptions thrown when it can not be normalized.
- Do not include raw text sent by the server in exception messages, as it could be used to forge log
  lines. The error in the message of `ScramServerErrorException` is now escaped and truncated;
  `getServerError()` still returns it as sent by the server.

### :rocket: New features

- Add `channelBinding(X509Certificate)` convenience overload to the client builder. Passing the
  server's leaf TLS certificate automatically configures `tls-server-end-point` channel binding
  (RFC 5929) without manually computing the binding data. If binding data cannot be derived from
  the certificate (e.g. EdDSA), the client never silently drops channel binding: `build()` fails
  under `REQUIRE`, or under `ALLOW` when the server advertises a `-PLUS` mechanism, with the
  underlying cause attached if the server advertises one. Under `ALLOW` without a `-PLUS` mechanism,
  the client sends the `y` gs2-cbind-flag, which a server that does support channel binding rejects.
  The two `channelBinding` overloads follow last-call-wins semantics, and passing `null` to either
  clears any configured binding.
- Add `maxIterationCount(int)` to the client builder, to configure the maximum iteration count accepted
  from the server when authenticating with a password (1,000,000 by default).
- Add `minIterationCount(int)` to the client builder, to reject servers asking for too few iterations
  when authenticating with a password. A low count makes it cheaper to guess the password offline from
  the client proof. The default is 4096, the minimum recommended by RFC 7677.
- Note for implementors: `ScramClient.FinalBuildStage` gained the methods above. The builder stage
  interfaces are not intended to be implemented outside this library, and are now documented as
  such.
- Add `ChannelBindingPolicy.of(String)` factory method to resolve a policy by name, accepting
  `"disable"`, `"allow"`, `"require"`, and `"prefer"` (alias for `"allow"`, for PostgreSQL
  `channel_binding=prefer` compatibility).

### :bug: Bug Fixes

- Fix RFC 5802 compliance for unknown `server-error-value` tokens: unrecognized values in the
  server-final-message are now reported as `ScramServerErrorException` (treated as `other-error`,
  with the raw token preserved in `getServerError()`) instead of throwing `IllegalArgumentException`.
- Report all malformed server messages with `ScramParseException`. Invalid base64 in the salt or in the
  verifier, an iteration count lower than 1, and a missing server nonce were reported with
  `IllegalArgumentException`. The salt is now checked in `serverFirstMessage()`, instead of failing later
  in `clientFinalMessage()`.
- Validate that the server nonce in the server-first-message contains only RFC 5802 printable
  characters; non-compliant nonces are now rejected with `ScramParseException` instead of being
  echoed back in the client-final-message.
- Validate the nonce returned by a custom `nonceSupplier` in the client builder: `build()` now throws
  `IllegalArgumentException` if it is empty or contains characters not permitted by RFC 5802,
  instead of producing an invalid client-first-message.
- `POSTGRESQL_PREPARATION` now uses the raw password if it's empty after SASLprep (e.g. a password with
  only a soft hyphen, U+00AD), the same as PostgreSQL does, instead of throwing
  `IllegalArgumentException`.

### :building_construction: Improvements

- `ScramServerErrorException` now includes the raw RFC token in `getMessage()` (e.g.
  `"invalid-proof: The client-provided proof is invalid"`) so the error is self-describing without
  needing to call `getServerError()` separately. `getMessage()` no longer returns `null`.
- Add `(String, Throwable)` constructors to `MechanismNegotiationException` and
  `ChannelBindingException`.
- Deprecate `StringPreparation.NO_PREPARATION`. Despite its name, it silently removes control characters
  from the password, and it rejects non US-ASCII ones. Use `SASL_PREPARATION`, which gives the same
  result for passwords with only printable US-ASCII characters.

### :ghost: Maintenance

- Replace `ConcurrentHashMap` with an unmodifiable `HashMap` for the static lookup tables in
  `ServerErrorValue` and `TlsServerEndpoint`.
- Updated Maven plugins, static analysis tools, test dependencies, GitHub Actions, Maven (3.10.3),
  and the Maven Wrapper (3.4.0).
- Add a japicmp API compatibility check against the previous release to the `checks` profile.

## [3.4] - 2026-06-10

### :bug: Bug Fixes

- Resolve regression when passing pre-computed keys `.clientAndServerKey(clientKey, serverKey)`.

### :rocket: New features

- Introduces a static OID-to-Digest mapping table for `TlsServerEndpoint` to guarantee resolution when friendly algorithm names are unavailable or provider-specific.

## [3.3] - 2026-06-04

### :lock: Security

- Prevent silent downgrade attacks during channel binding negotiation via unsupported certificate algorithms. [GHSA-p9jg-fcr6-3mhf](https://github.com/ongres/scram/security/advisories/GHSA-p9jg-fcr6-3mhf)
- Harden memory security by explicitly zeroing out highly sensitive cryptographic keys (`saltedPassword`, `clientKey`, and `serverKey`) immediately following the client final message exchange to prevent lingering material in heap memory.

### :rocket: New features

- Implement an interrupt-aware implementation of the PBKDF2 'hi' function introducing `ScramInterruptedException`, utilizing a stride-based check to allow long-running cryptographic operations to safely abort without blocking thread shutdown.
- Introduce `.channelBindingPolicy()` to the client builder to explicitly configure `DISABLE`, `ALLOW` (default), and `REQUIRE` enforcement modes.
- Introduce `MechanismNegotiationException` and `ChannelBindingException` runtime exception hierarchy to provide granular, precise failure types for driver integration loops instead of relying on generic `IllegalArgumentException` throws.
- Add support for `RSASSA-PSS` server certificate signature extraction to ensure modern cryptographic algorithms are supported during `tls-server-end-point` channel binding computations.
- Add support for `SCRAM-SHA3-512` and `SCRAM-SHA3-512-PLUS` SASL mechanisms to provide modern NIST SHA-3 hashing standards with higher cryptographic resilience against length-extension attacks (supported on modern JVMs only).

### :building_construction: Improvements

- Update the `saslprep` dependency to 2.4.
- Updated internal Maven plugins and project dependencies to their latest stable versions.

## [3.2.1] - 2026-12-13

### :lock: Security

- Prevent silent downgrade attacks during channel binding negotiation via unsupported certificate
  algorithms. Backports `TlsServerEndpoint.getChannelBindingHash` and `.channelBindingPolicy()` on
  the client builder from 3.3/3.4 to the 3.2 line; `build()` failures that 3.2 reported as
  `IllegalArgumentException` keep that type.
  [GHSA-p9jg-fcr6-3mhf](https://github.com/ongres/scram/security/advisories/GHSA-p9jg-fcr6-3mhf)

### :bug: Bug Fixes

- Compute `tls-server-end-point` channel binding data for `RSASSA-PSS` server certificates, for
  which `getChannelBindingData` returned an empty array.
- Compute `tls-server-end-point` channel binding data when the security provider spells the
  signature algorithm name in upper case, as BouncyCastle does (`SHA256WITHRSA`), or gives no name
  the client recognizes but a known OID.

## [3.2] - 2025-09-16

### :lock: Security

- Fix Timing Attack Vulnerability in SCRAM Authentication

### :ghost: Maintenance

- Updated dependencies and maven plugins.
- Use `central-publishing-maven-plugin` to deploy to Maven Central.

## [3.1] - 2024-06-26

### :building_construction: Improvements

- Ensure the `LICENSE` file is included in the Jar file.
- Update of the `saslprep` dependency to 2.2.

### :ghost: Maintenance

- Added coverage report module.
- Updated dependencies and maven plugins.
- Remove `nexus-staging-maven-plugin`.

## [3.0] - 2024-04-03

### :boom: Breaking changes

- :warning: Full refactor of the `scram` java implementation, this release is compatible with Java 8+, but it's incompatible with previous releases :warning:

### :rocket: New features

- Fully rewrite the `ScramClient` allowing negotiation of channel-binding properly.
- Create Multi-release Modular JARs, the modules names are:
  - `com.ongres.scram.common` for the common scram messages.
  - `com.ongres.scram.client` for the scram client implementation.
- Add `StringPreparation.POSTGRESQL_PREPARATION`, for any error in SASL preparation, it falls back to return the raw string.
- Now the released jars are reproducible.
- Publish CycloneDX SBOM.
- Implementation of `tls-server-end-point` channel binding data extraction.

### :building_construction: Improvements

- Update of the `saslprep` dependency to 2.1.
- Now the password is passed as a `char[]`.
- Improve Javadoc documentation.

### :ghost: Maintenance

- Migrate the main repo back to GitHub.
- Remove the shaded Bouncy Castle pbkdf2 and base64 implementation used for Java 7 support.

[3.0]: https://github.com/ongres/scram/compare/2.1...3.0
[3.1]: https://github.com/ongres/scram/compare/3.0...3.1
[3.2]: https://github.com/ongres/scram/compare/3.1...3.2
[3.2.1]: https://github.com/ongres/scram/compare/3.2...3.2.1
[3.3]: https://github.com/ongres/scram/compare/3.2...3.3
[3.4]: https://github.com/ongres/scram/compare/3.3...3.4
[Unreleased]: https://github.com/ongres/scram/compare/3.4...main

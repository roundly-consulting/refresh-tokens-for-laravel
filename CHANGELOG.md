# Changelog

All notable changes to `refresh-tokens-for-laravel` are documented in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## Unreleased

## 2.1.1 - 2026-12-16

### Fixed

- `issue()` and `rotate()` refuse an `ipAddress` longer than the 45-byte `ip_address` column before any query, so a rotation never spends the presented token on an insert that fails.
- The blank-pepper check is pinned to `" \t\n\r\0\x0B"`: PHP 8.6's `trim()` also strips a form feed, so a form-feed `hash.key` turned into "no pepper" (and `about` reported it `MISSING`) on 8.6 only. It is a pepper on every PHP version again, as in the Rust twin.

## 2.1.0 - 2026-11-23

### Added

- `RefreshTokens::attempt($plain, ?$ownerType)` (`AttemptRedemptionAction`): redeems exactly like `redeem()`, with
  the same claim, reuse detection and events, but returns a `RedemptionAttempt` (`?RedemptionResult $result`,
  `RedemptionFailure $failure`, `succeeded()`, `superseded()`). `RedemptionFailure::Superseded` means the token was
  rotated inside `rotation.grace` and its session lives on: a late duplicate, or a concurrent refresh that lost the
  claim. A caller can then keep the newer token instead of signing the user out. Every other failure is
  `Refused`, including a token revoked by logout or a security response inside the grace, a family revoked in the
  meantime, an unknown or expired token, and another owner type's token.
- `RefreshTokens::fake()`: `assertSuperseded()` / `assertNothingSuperseded()`, and `RecordedOperation::$failure`.

### Changed

- `redeem()` now delegates to `attempt()`. Its signature and behaviour are unchanged: `null` on any failure.

## 2.0.0 - 2026-11-07

### Changed

- **Breaking:** requires Laravel 13; Laravel 12 is no longer supported. Upgrade the application to Laravel 13 before updating.
- Requires the 2.x releases of the Roundly packages it builds on (their Laravel 13 releases).
- Maintenance: tested on PHP 8.4, 8.5 and 8.6; the test suite runs on Pest 5.

## 1.1.3 - 2026-10-17

### Fixed

- Factories build the configured model when a host swaps it.

## 1.1.2 - 2026-10-11

### Changed

- Maintenance: requires the latest roundly packages — package-toolkit `^1.3.0`, crypto `^1.1.2`,
  enums `^1.1.0`; dev: testing `^1.2.1`.

## 1.1.1 - 2026-10-11

### Changed

- Maintenance: `roundly-consulting/package-toolkit-for-laravel` is now required at `^1.3` (was
  `^1.0`); the facade fix under Security builds on it, so `composer update` pulls it in. The
  dev-only `testing-for-laravel` floor is now `^1.2`.

### Security

- Flat facade calls (`RefreshTokens::redeem()`, `RefreshTokens::rotate()`,
  `RefreshTokens::revoke()`) no longer leave their `#[SensitiveParameter]` argument (the plaintext
  refresh token) in the facade's stack frame; package-toolkit `^1.3`.

## 1.1.0 - 2026-10-07

### Changed

- **Behaviour change:** `issue()` with `familyId` (and `for($owner)->inFamily(…)->issue()`) refuses a
  family whose newest token expired unused with `InvalidTokenFamilyException::expired()`. An
  uncapped family (`absolute_ttl = 0`) used to be resumed with a fresh full TTL, reviving a session
  that `redeem()` and `sessions()` already treated as over. A token just consumed by `redeem()` is
  still inherited, so `redeem()` → mint → `issue(familyId: …)` works as before.
- Documentation: the README's refresh example minted the new access token before `rotate()`, which
  is the only place the owner becomes known. It now picks the access token's id first, rotates with
  it and mints for `$rotation->user`, and points to `redeem()` → mint → `issue()` for the other order.
- Documentation: the README hero image uses an absolute URL, so it renders on Packagist and
  outside GitHub.
- Maintenance: `composer.json` `homepage` and `support.docs` point at the documentation site.

### Fixed

- `issue()` refuses an `accessReference` longer than the 64-byte `access_reference` column with
  `InvalidTokenConfigurationException`, before any query. SQLite used to store it while
  PostgreSQL and strict MySQL raised a raw `QueryException`.
- `rotate()` raises input and config errors — a `RotationContext` `ttl` below 1, an
  `accessReference` over 64 bytes, an invalid `ttl`, `absolute_ttl` or `token_length` config — as
  `InvalidTokenConfigurationException` before it spends the presented token. It used to claim the
  token first, so the client's retry counted as reuse and logged the user out. `issue()` now reads
  the same config before its first query.
- `issue()` with `familyId` refuses a family past its absolute lifetime with
  `InvalidTokenFamilyException::expired()`. It used to issue a token that had already expired and
  fire `RefreshTokenIssued` for it.
- `issue()` with a caller-chosen `newFamilyId` (`startingFamily()`) re-checks the id after its
  insert: when another issue rooted the same id in between, its row is withdrawn and
  `InvalidTokenFamilyException::alreadyExists()` is thrown. Two concurrent roots used to share one
  family across two owners.
- Reuse detection, the reuse check an inheriting `issue()` makes, and the in-grace sweep of
  `revoke($plain)` are scoped to the presented token's owner, so a family id that spans two owners
  can no longer let one owner's replay log the other out.
- **Behaviour change:** `revoke($plain)` with a token that expired unused returns `false` and does
  nothing, as documented for a session that has already ended. It used to return `true`, dispatch
  `SessionRevoked` and call the `AccessTokenRevoker` with a stale reference.

### Security

- Reuse detection writes its verdict on the family before it scans for live members. A rotation
  replacement inserted between that scan and the verdict used to pass every family check and
  survive the theft response as a live session until its next refresh.
- The theft response also closes a session caught mid-rotation (its newest token claimed by a
  refresh whose replacement is not issued yet): that row is relabelled `ReuseDetected`, its access
  token is denied through the `AccessTokenRevoker`, and `SessionRevoked` fires. Before, the access
  token outlived the verdict. The redeem and logout (`revoke($plain)`) paths behave the same.
- **Event semantics:** `RefreshTokenReuseDetected` now fires for that case too, with the sealed
  session counted in `revokedCount` (≥ 1). It used to fire only when a live row was revoked, so
  whether a theft raised an alert depended on timing. A replay into a family that is already over
  still fires nothing.

## 1.0.0 - 2026-10-03

Initial public release.

### Added

- Opaque, rotating refresh tokens through the `RefreshTokens` facade — `issue()` (or the fluent
  `for($owner)->…->issue()` builder), `redeem()`, `rotate()` and `revoke($plain)` — linked to the
  host's own access tokens. The facade is sugar over the injectable `RefreshTokensManager`; every
  method is backed by an action class (`RotateRefreshTokenAction`, `RevokeRefreshTokenAction`, …).
- SHA-256 storage at rest with an optional HMAC pepper; the plaintext is returned once and never
  persisted.
- Atomic, single-query rotation that stops double spending, with guard-scoped redemption per
  owner type.
- Always-on reuse detection: presenting a spent token — to redeem it or to log out with it —
  revokes its whole family and fires `RefreshTokenReuseDetected`.
- Polymorphic owners (bigint, UUID or ULID), so users, API clients and admins share one table,
  via the `HasRefreshTokens` trait.
- Device sessions through the owner-scoped `RefreshTokens::sessions($owner)` handle — `all()`,
  `find()`, `revoke()`, `revokeOthers()`, `revokeAllExcept()`, `revokeAll()` — with typed
  `RevocationReason`s, plus `$user` verbs such as `revokeAllSessions()` that delegate to it.
- A sliding TTL with an absolute session lifetime cap, and session `meta` inherited across
  rotations.
- `RefreshTokens::session($row)` — `enrich()` host-supplied device and location data onto a
  session, or `revoke()` that one row (by model or key).
- An `AccessTokenRevoker` contract to deny linked access tokens on revocation, with a
  `FakeAccessTokenRevoker` for tests.
- `RefreshTokenIssued`, `RefreshTokenRedeemed`, `SessionRevoked` and `RefreshTokenReuseDetected`
  events carrying ids only.
- `RefreshTokens::prune(?days)` and the `refresh-tokens:prune` command for revoked and expired
  rows, plus a `Prunable` model for `model:prune --model=…` (retention floored at one day on
  every path).
- `RefreshTokens::fake()` — a recording, still-performing fake with `assertIssued(for:)`,
  `assertRedeemed()`, `assertRotated()`, `assertRevoked(for:, reason:)`, `assertEnriched()`,
  `assertPruned()` and an `assertNothing…()` for each; it records calls made through the facade,
  the injected manager, the sub-accessors and the `HasRefreshTokens` trait.

### Changed (since the pre-release API)

- Facade `RefreshToken` → `RefreshTokens` (and the `RefreshTokens` alias); the root
  `RefreshTokens` → `RefreshTokensManager`. The `RefreshTokenManager` and `SessionManager`
  contracts are removed — inject `RefreshTokensManager`.
- Flat session verbs moved onto handles: `listFor()` → `sessions($o)->all()`, `findSession()` →
  `sessions($o)->find()`, `revokeSession()` → `sessions($o)->revoke()`, `revokeAllExcept()` /
  `revokeOthers()` → `sessions($o)->…`, `revokeAll()` / `revokeAllFor()` →
  `sessions($o)->revokeAll()`, `enrich()` → `session($row)->enrich()`, `revoke($row)` →
  `session($row)->revoke()`. `revoke()` now takes a plaintext only and returns `bool`.
- `refresh-tokens:prune` prints the count only.

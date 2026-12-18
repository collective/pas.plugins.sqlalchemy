# 03 — Modern password hashing using Python cryptography

Type: research
Status: resolved (recommendation)
Date: 2026-12-18
Repo: `pas.plugins.sqlalchemy`
Branch: `research/03-password-hashing`

## Executive summary

**Yes, transparent rehash-on-login is possible.** The plaintext password is available in exactly one authentication code path: `Plugin.authenticateCredentials(credentials)` (`src/pas/plugins/sqlalchemy/plugin.py:311-324`), which passes `credentials["password"]` to `user.check_password(password)`. On successful verification of a legacy SHA-1 hash (or an Argon2id hash with outdated parameters), the plugin can call the existing `user.set_password(password)` contract method; `z3c.saconfig` sessions are registered with `zope.sqlalchemy`, so the ORM UPDATE is flushed/committed by the normal Zope request transaction at the end of the login request. No explicit `transaction.commit()` inside the auth plugin is needed or desirable.

**Recommended implementation:**

1. Use `cryptography`'s **Argon2id** KDF primitives with its PHC helpers
   (`Argon2id.derive_phc_encoded` / `Argon2id.verify_phc_encoded`), requiring
   `cryptography>=45.0.1` (current release: `51.0.1`). Do not implement the hash
   encoding/verification yourself.
2. Default parameters: **Argon2id, memory_cost=19456 KiB (19 MiB), iterations=2,
   lanes=1, length=32 bytes, 16-byte random salt** (OWASP current minimum
   configuration; allow tuning upward, see parameter table below).
3. Store the **PHC string** in `users.password`. With the recommended
   parameters it is **97 characters** (`$argon2id$v=19$m=19456,t=2,p=1$<22-char-salt>$<43-char-hash>`),
   which **does not fit `users.password String(64)`** on PostgreSQL/MySQL. Widen
   to `String(255)` (or `Text`) and add a schema upgrade step. `users.salt
   String(12)` is needed only for legacy hashes; new hashes embed the salt and
   can set `salt` to `NULL` (or empty).
4. Keep a constant-time legacy shim for salted SHA-1 verification, and
   transparently rehash to Argon2id on the next successful login.
5. Add a GenericSetup upgrade step for the column widening, but document its
   limits: it cannot convert SHA-1 hashes offline (one-way, salted), and old
   installations that predate profile metadata/version recording may need a
   manual/reinstall migration path.

`cryptography` is the primary recommendation because the user asked to start
from its primitives, it has built-in PHC encoding/verification (since 45.0.0),
constant-time verification in its backend, and broad wheel coverage. The main
caveat is that **Argon2id in `cryptography` requires OpenSSL >=3.2.0** (or the
shipped wheels, which bundle a modern OpenSSL) and is unavailable in FIPS mode;
if that constraint is unacceptable, `argon2-cffi` is the best-maintained
higher-level alternative. `bcrypt` is not recommended for new hashes (legacy
only per OWASP, 72-byte limit), although its 60-character hash happens to fit
`String(64)`.

---

## 1. What the repository does today

### 1.1 Schema and hashing code

`model.User` (`src/pas/plugins/sqlalchemy/model.py:83-161`):

- `_password = Column("password", String(64))`
- `_salt = Column("salt", String(12))`
- `generate_salt()` uses `random.sample(string.ascii_letters, 12)` (not a
  cryptographically secure RNG; 12 ASCII letters = 12 bytes).
- `encrypt(password)` computes `sha1((password + self.salt).encode()).hexdigest()`
  (40 lowercase hex characters).
- `set_password(password)` generates a salt and stores the 40-char SHA-1 hex.
- `check_password(password)` uses `self.encrypt(password) == self.password`
  (not constant-time).

So a legacy password value is 40 characters, and the separate salt is 12
characters; the existing `String(64)` / `String(12)` columns fit that format.

### 1.2 Authentication and password-setting call paths

- `Plugin.authenticateCredentials` (`plugin.py:311-324`) gets `login`/`password`
  from credentials, queries `self.user_class` by `login`, and tests
  `user.check_password(password)`. **This is the only place where a login
  plaintext is available during verification.**
- `Plugin.doChangeUser` (`plugin.py:275-285`) and `Plugin.addUser`
  (`plugin.py:421-434`) receive a new plaintext and call `user.set_password(password)`.
  They already rely on the request transaction for persistence; they do not call
  `session.commit()` or `transaction.commit()`.
- `interfaces.IPasswordAware` (`interfaces.py:6-13`) requires
  `check_password(password)` and `set_password(password)`.
  `IEncryptedPasswordAware` (`interfaces.py:15-21`) adds `encrypt(password)` and
  `generate_salt()`. `model.User` implements `IUser` and
  `IEncryptedPasswordAware`.
- `plugin.py` uses only `user.set_password(...)` and `user.check_password(...)`;
  it does not call `encrypt`/`generate_salt` or rely on the `.password`
  attribute directly.

### 1.3 Session/transaction wiring

The plugin gets its session via `named_scoped_session("pas.plugins.sqlalchemy")`
(`plugin.py:42`). `z3c.saconfig`'s `GloballyScopedSession.sessionFactory()` calls
`zope.sqlalchemy.register(session)` when it creates each session
([z3c.saconfig `utility.py`](https://github.com/zopefoundation/z3c.saconfig/blob/master/src/z3c/saconfig/utility.py)).
`zope.sqlalchemy.register` installs `ZopeTransactionEvents`: sessions join the
current Zope transaction on `after_begin`/`after_attach`; `after_flush` marks the
session changed; `SessionDataManager.tpc_begin()` calls `session.flush()` and
`tpc_vote()` commits the SQLAlchemy transaction
([zope.sqlalchemy `datamanager.py`](https://github.com/zopefoundation/zope.sqlalchemy/blob/master/src/zope/sqlalchemy/datamanager.py)).
This is the mechanism that should commit rehashes.

### 1.4 Profiles and DB setup today

- `configure.zcml` registers two GenericSetup profiles: `default` (directory
  `profiles/install`) and `uninstall` (directory `profiles/uninstall`).
- The install profile has only `import_steps.xml` and a marker file; there is
  **no `metadata.xml`** with a profile `<version>` and **no upgrade steps**.
- `setup_db.prepare(engine)` only calls `Base.metadata.create_all(engine)`.
  `create_all` creates missing tables/columns on new databases but does not
  alter an existing `users.password` column.
- `setuphandlers.install(context)` only registers/activates the PAS plugin; it
  intentionally does not require a configured DB connection (README/CHANGELOG).

---

## 2. Current guidance and algorithm comparison

### 2.1 OWASP Password Storage Cheat Sheet

Source:
[OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
(accessed 2026-12-18).

Key current guidance:

- Prefer **Argon2id**. Minimum configurations listed:
  - `m=47104` (46 MiB), `t=1`, `p=1`
  - `m=19456` (19 MiB), `t=2`, `p=1`
  - `m=12288` (12 MiB), `t=3`, `p=1`
  - `m=9216` (9 MiB), `t=4`, `p=1`
  - `m=7168` (7 MiB), `t=5`, `p=1`
  Benchmark/tune for the target system; a hash should generally take less than
  one second. Increasing `p` does not guarantee a slower attack.
- If Argon2id is unavailable, use **scrypt** with e.g. `N=2^17` (128 MiB),
  `r=8`, `p=1` (or equivalent trade-offs at lower memory / higher p).
- **bcrypt** should only be used for legacy systems where Argon2 and scrypt are
  not available; minimum work factor 10; maximum input length **72 bytes**.
  Pre-hashing with a fast hash has documented null-byte/password-shucking risks.
- **PBKDF2** is preferred only where FIPS-140 compliance is required; use
  HMAC-SHA-256 with **600,000 iterations** (or SHA-512 with 220,000).
- **Upgrading legacy hashes**: when a user authenticates and provides the
  plaintext, rehash with the new algorithm. Legacy hashes remain until login
  (or can be expired/forced to reset). Support a mix of old and new algorithms
  using a standard encoded format such as the PHC string format.

### 2.2 Comparison of maintained options

Versions and Python/wheel data below were read from PyPI JSON APIs on
2026-12-18.

| Option | Latest version; Python support | Wheel availability relevant to Plone 6.2 (Py 3.10–3.14) | Encoded format / length | Notes |
|---|---|---|---|---|
| **`cryptography` Argon2id** | `51.0.1`; `requires_python >=3.9` (excluding 3.9.0/3.9.1) | cp39-abi3 / cp311-abi3 / cp314t / cp315 wheels for Linux (manylinux/musllinux), macOS arm64, Windows; current wheels bundle OpenSSL 4.1.1; 49.0.0 removed x86_64 macOS and 32-bit Windows wheels | PHC string via `derive_phc_encoded`; ~97 chars for recommended params | Built-in PHC encode/verify; constant-time compare in Rust backend; **requires OpenSSL >=3.2.0** and unsupported in FIPS mode |
| **`cryptography` Scrypt** | in `cryptography 1.6+` | same package wheels | No PHC helper; you must define/format your own `n/r/p/salt/hash` encoding (~90+ chars) | Memory-hard; OWASP fallback when Argon2id unavailable; raises `UnsupportedAlgorithm` if OpenSSL lacks scrypt |
| **`cryptography` PBKDF2HMAC** | in `cryptography 0.2+` | same package wheels | No PHC helper; custom encoding needed (~90+ chars) | OWASP/FIPS option only; cryptography docs recommend scrypt over PBKDF2 for password storage |
| **`argon2-cffi`** | `25.1.0`; `requires_python >=3.8`; depends on `argon2-cffi-bindings` `26.2.0` (`>=3.10`) | `argon2-cffi` is pure `py3-none-any`; bindings publish abi3 wheels (`cp310-abi3`, plus free-threaded cp314t/cp315) for Linux/macOS/Windows | PHC format, e.g. `$argon2id$v=19$m=65536,t=3,p=4$...`; ~97 chars | Dedicated high-level API: `PasswordHasher`, `hash`, `verify`, `check_needs_rehash`, automatic salt; no OpenSSL dependency; default profile is RFC 9106 low-memory (64 MiB, t=3, p=4) |
| **`bcrypt`** | `5.1.0`; `requires_python >=3.9` | cp39-abi3 / cp314t / cp315 wheels for Linux/macOS arm64/Windows | `$2b$12$...` **60 chars** | Fits existing `String(64)` without widening; but OWASP says legacy only; `hashpw` raises `ValueError` for >72-byte passwords; source build needs Rust; no schema change |

#### `cryptography` Argon2id details (primary choice)

From the
[`cryptography` KDF documentation](https://cryptography.io/en/latest/hazmat/primitives/key-derivation-functions/)
and [changelog](https://cryptography.io/en/latest/changelog/):

- `Argon2id` was added in **cryptography 44.0.0** and requires **OpenSSL 3.2.0+**.
  The constructor/derive/verify methods raise
  `cryptography.exceptions.UnsupportedAlgorithm` if the linked OpenSSL does not
  support Argon2id. In the current Rust backend source, it also raises
  `UnsupportedAlgorithm` when FIPS mode is enabled:
  [`src/rust/src/backend/kdf.rs`](https://github.com/pyca/cryptography/blob/main/src/rust/src/backend/kdf.rs).
- `derive_phc_encoded()` and `verify_phc_encoded()` were added in
  **cryptography 45.0.0** (45.0.0 was yanked; use **>=45.0.1**). They are the
  recommended way to avoid hand-rolling password hash encoding/parsing.
- Constructor arguments (keyword-only):
  `Argon2id(*, salt, length, iterations, lanes, memory_cost, ad=None, secret=None)`.
  Salt should be unique and randomly generated, recommended 16 bytes or longer.
  `memory_cost` is in KiB and must be at least `8 * lanes`.
- `derive_phc_encoded(key_material)` returns:
  `$argon2id$v=19$m=<memory_cost>,t=<iterations>,p=<lanes>$<salt>$<key>`
  using standard base64 without padding for salt and key.
- `Argon2id.verify_phc_encoded(key_material, phc_encoded, secret=None)`
  parses the parameters, recomputes, and compares in constant time; it raises
  `cryptography.exceptions.InvalidKey` on mismatch, malformed PHC, wrong
  variant/version, or invalid base64. The Rust backend uses
  `constant_time::bytes_eq` for both `verify()` and `verify_phc_encoded()`.
  Catch `InvalidKey` and return `False`.
- Wheel policy: current `cryptography 51.0.1` wheels are statically linked with
  OpenSSL 4.1.1 (changelog 51.0.0), so Argon2id is available out of the box on
  supported wheel platforms. Source builds or distro packages linked against
  old OpenSSL (<3.2.0) will import `cryptography` fine but fail at runtime with
  `UnsupportedAlgorithm` for Argon2id. If deployment cannot guarantee
  OpenSSL >=3.2/wheels (or needs FIPS), fall back to `Scrypt`/`PBKDF2HMAC`
  primitives or `argon2-cffi`.
- `cryptography` 51 supports Python >=3.9 and publishes `cp39-abi3` wheels plus
  newer abi3/free-threaded tags; this covers Plone 6.2's Python versions.
  Note 49.0.0 dropped x86_64 macOS wheels and 32-bit Windows wheels, and 48.0.0
  dropped Python 3.8.

#### `cryptography` Scrypt and PBKDF2 notes

- `Scrypt` has been in `cryptography` since 1.6 and takes
  `Scrypt(salt, length, n, r, p)`. It has `derive`/`verify` (`verify` raises
  `InvalidKey`) and `UnsupportedAlgorithm` if OpenSSL lacks scrypt. There is no
  built-in PHC string helper; using it would require defining a versioned
  encoding/parsing format in this project, which is extra surface area. OWASP's
  minimum scrypt settings need at least 32–128 MiB depending on `p`; encoded
  output still exceeds `String(64)`.
- `PBKDF2HMAC` has been in `cryptography` since 0.2 and takes
  `algorithm=hashes.SHA256(), length, salt, iterations`. The cryptography docs
  say a KDF such as scrypt is generally better for password storage; OWASP
  reserves PBKDF2 for FIPS-140 requirements (600,000 iterations for
  HMAC-SHA-256). It also has no PHC helper, so a custom encoded format would be
  required; encoded output also exceeds 64 chars.

#### `argon2-cffi` details (best higher-level alternative)

Sources:
[argon2-cffi API docs](https://argon2-cffi.readthedocs.io/en/stable/api.html),
[PyPI argon2-cffi](https://pypi.org/project/argon2-cffi/),
[PyPI argon2-cffi-bindings](https://pypi.org/project/argon2-cffi-bindings/).

- `argon2.PasswordHasher(time_cost=3, memory_cost=65536, parallelism=4,
  hash_len=32, salt_len=16, type=Type.ID)` defaults to Argon2id and the
  RFC 9106 low-memory profile (`m=65536, t=3, p=4`). It generates salts
  internally, returns an encoded PHC hash string, and `verify(hash, password)`
  raises `VerifyMismatchError`/`VerificationError`/`InvalidHashError`.
- `check_needs_rehash(hash)` checks whether a stored hash matches the hasher's
  current parameters; the docs explicitly recommend checking and rehashing
  after each successful authentication.
- `argon2-cffi` is a pure-Python wheel; `argon2-cffi-bindings` is a separate
  CFFI C binding package with abi3 wheels for Python 3.10–3.14 (plus
  free-threaded 3.14/3.15). It does not depend on the system OpenSSL version,
  which makes it more predictable in FIPS/old-OpenSSL environments. Its latest
  bindings require Python >=3.10, matching Plone 6.2's initial minimum (current
  Plone 6.2.4 core requires >=3.11).
- If the project chose `argon2-cffi`, the encoded length is the same PHC format
  (~97 chars), so the same `String(64)` schema change is still required.

#### `bcrypt` details

Sources:
[PyPI bcrypt](https://pypi.org/project/bcrypt/),
[OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html).

- PyPI README says bcrypt is "acceptable" but "you should really use argon2id
  or scrypt"; OWASP restricts bcrypt to legacy systems.
- Current `bcrypt` requires Python >=3.9 and publishes cp39-abi3 wheels; the
  default `gensalt()` rounds is 12. Output is 60 characters, which fits the
  existing `String(64)` column and embeds the salt (60 chars leaves no room for
  anything else, but it fits).
- Since bcrypt 5.x, passwords longer than **72 bytes** raise `ValueError`
  (previously silent truncation). Handling arbitrary Unicode password input
  would require pre-hashing with base64/HMAC and careful pepper/shumming
  mitigations; OWASP warns this is dangerous if done naively.
- Verdict: only consider bcrypt if avoiding a schema change is an absolute
  constraint; it is not the best modern choice and conflicts with the user's
  request to start from `cryptography` primitives.

### 2.3 Plone 6.2 Python compatibility

- Plone 6.2 upgrade docs state "Plone 6.2 supports Python 3.14"
  ([Plone 6.2 upgrade docs](https://6.docs.plone.org/backend/upgrading/version-specific-migration/upgrade-to-62.html)).
- PyPI metadata: `Plone 6.2.0` / `Products.CMFPlone 6.2.0` declare
  `requires_python >=3.10` (classifiers include Python 3.10–3.14); `Plone 6.2.4`
  / `Products.CMFPlone 6.2.4` declare `>=3.10` / `>=3.11` respectively
  (current 6.2.4 core classifiers include 3.11–3.15). So the practical target
  range is Python 3.10–3.14 (current 6.2.4 effectively >=3.11).
- `cryptography 51.0.1`, `argon2-cffi 25.1.0` + bindings `26.2.0`, and
  `bcrypt 5.1.0` all publish compatible wheels for CPython 3.10–3.14 on the
  mainstream Linux/Windows/macOS-arm64 platforms. If the project wants to keep
  Python 3.10 support, note `z3c.saconfig 2.1` itself now requires Python >=3.11
  (2.0 supports >=3.9); unrelated to hashing but relevant to the 3.10 claim.

---

## 3. Recommended parameters, encoded format, and schema

### 3.1 Concrete recommendation

Implement a small dedicated module (e.g. `security.py`) around `cryptography`,
with configurable constants:

```python
from cryptography.exceptions import InvalidKey, UnsupportedAlgorithm
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
import os

ARGON2_TIME_COST = 2          # iterations
ARGON2_MEMORY_COST = 19456    # KiB = 19 MiB
ARGON2_PARALLELISM = 1        # lanes
ARGON2_HASH_LENGTH = 32       # bytes
ARGON2_SALT_LENGTH = 16       # bytes

def hash_password(password: str) -> str:
    salt = os.urandom(ARGON2_SALT_LENGTH)
    kdf = Argon2id(
        salt=salt,
        length=ARGON2_HASH_LENGTH,
        iterations=ARGON2_TIME_COST,
        lanes=ARGON2_PARALLELISM,
        memory_cost=ARGON2_MEMORY_COST,
    )
    return kdf.derive_phc_encoded(password.encode("utf-8"))
```

The values above are the OWASP current minimum `m=19456, t=2, p=1`; tune them
on the target hardware (OWASP says a hash should generally take <1s; pick one
of the equivalent OWASP configurations or higher). Keep the parameters in one
module so `needs_rehash` can compare against them.

For password input: encode `str` as UTF-8; do not truncate, normalize away
characters, or pre-hash. Argon2id accepts arbitrary byte sequences, including
NUL bytes and non-ASCII text (OWASP "International Characters" guidance).
No pepper is recommended by default for this addon because it adds secret
management/rotation requirements; `cryptography` exposes the `secret` argument
if a deployment later wants a configured pepper.

### 3.2 PHC format and length

`Argon2id.derive_phc_encoded()` emits:

```
$argon2id$v=19$m=19456,t=2,p=1$<base64-no-pad salt>$<base64-no-pad hash>
```

- Prefix `$argon2id$v=19$m=19456,t=2,p=1$` = 31 characters.
- 16-byte salt, base64 without padding = 22 characters.
- 32-byte derived key, base64 without padding = 43 characters.
- Total = 31 + 22 + 1 + 43 = **97 characters**.

Other OWASP configs are similar: `m=47104,t=1,p=1` = 97;
`m=12288,t=3,p=1` = 97; `m=7168,t=5,p=1` = 96; `m=65536,t=3,p=4` = 97.
A future parameter expansion (e.g. 7-digit memory cost) is ~100 chars, so
`String(255)` gives ample headroom.

**Conclusion: does not fit `users.password String(64)`.** PostgreSQL and MySQL
enforce `VARCHAR(64)` and will reject/truncate the 97-char value; SQLite does
not enforce `VARCHAR` length, which is a trap for tests (in-memory SQLite will
appear to work while production fails). `users.salt String(12)` also cannot
hold the 16-byte/22-char base64 salt, but it is no longer needed because PHC
embeds the salt.

### 3.3 Schema change recommendation

- Widen `users.password` from `String(64)` to **`String(255)`** (or `Text`;
  `String(255)` is portable and sufficient for the current/foreseeable PHC
  length). Update `model.User._password` to `String(255)`.
- Keep `users.salt` as `String(12)` for legacy rows; for newly hashed rows set
  `_salt = None` (column is nullable) or `""`. Do **not** drop the salt column
  until every legacy row has been converted/rehashed, because legacy SHA-1
  verification needs it. Widening salt to e.g. `String(64)` is optional only if
  you want to keep populating it separately; the PHC string already carries the
  salt.
- `setup_db.prepare(engine)` (`setup_db.py:6-8`) uses `create_all`, which only
  creates missing tables; it will not alter an existing `users.password`.
  Existing databases therefore need an explicit migration/upgrade step.

Alternative schema option: add a new nullable `password_hash String(255)`
column via portable `ALTER TABLE ... ADD COLUMN` (works on SQLite, PostgreSQL,
MySQL) and leave the legacy `password`/`salt` columns untouched. That avoids
dialect-specific `ALTER COLUMN` and SQLite table rebuilds, but requires mapping
two columns in the model, clearing legacy columns after rehash to remove the
old SHA-1, and updating custom models. Widening `users.password` is simpler and
keeps `user.password` as the single current-hash attribute; use the new-column
variant only if avoiding SQLite table rebuilds/ALTER-COLUMN is a priority.

---

## 4. Constant-time verification and model contract

### 4.1 Verification API

For a stored Argon2id PHC string:

```python
from cryptography.exceptions import InvalidKey
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

def verify_argon2(password: str, stored: str) -> bool:
    try:
        Argon2id.verify_phc_encoded(password.encode("utf-8"), stored)
    except InvalidKey:
        return False
    return True
```

`verify_phc_encoded` is a classmethod that parses the PHC string, recomputes the
derived key with the stored parameters/salt, and compares using
`constant_time::bytes_eq` in the `cryptography` Rust backend. It only supports
the variant/version it recognises (`$argon2id$v=19$m=...,t=...,p=...$...`, with
`m,t,p` in that order, base64 without padding); malformed or mismatched strings
raise `InvalidKey`. Catch it and fail closed. (Do not catch `UnsupportedAlgorithm`
as a wrong password; log it as a deployment/runtime problem — see below.)

For legacy SHA-1, replace `==` with `hmac.compare_digest` so the shim is also
constant-time.

### 4.2 Preserving `IPasswordAware` / `IEncryptedPasswordAware` and custom models

- Keep `IPasswordAware` exactly as-is: `check_password(password)` returns bool;
  `set_password(password)` replaces the stored hash. The plugin already calls
  only these two methods.
- Keep `IEncryptedPasswordAware` methods available for custom code:
  `encrypt(password)` can return a newly generated Argon2id PHC string (or
  delegate to the hashing helper), and `generate_salt()` can return a random
  salt string (e.g. from `os.urandom`/`secrets`). Because the modern PHC string
  embeds its own salt, `set_password()` should not depend on the `salt` column;
  document `generate_salt()` as legacy/compatibility API (or preserve a separate
  salt only if the salt column is widened). Do not remove methods from the
  interfaces; removing them would break custom models.
- Default `model.User` should implement both legacy and modern verification and
  expose an optional hook, e.g. `needs_rehash()` (or module helper
  `password_needs_rehash(stored)`), that returns `True` for a legacy 40-char
  SHA-1 hash or an Argon2id hash whose prefix/parameters differ from the current
  configured constants. Compare the canonical PHC prefix
  (`f"$argon2id$v=19$m={ARGON2_MEMORY_COST},t={ARGON2_TIME_COST},p={ARGON2_PARALLELISM}$"`)
  or parse only the parameter prefix; `cryptography` handles full verification.
- Do not add `needs_rehash` as a required method on `IPasswordAware` (that would
  break existing custom models). Add it to the default `User` and have the
  plugin detect it optionally with `getattr(user, "needs_rehash", None)`.
  Custom models that implement their own `IPasswordAware`:
  - if they subclass default `User`, they inherit the new hashing/rehash
    behavior automatically;
  - if they implement their own model/storage, they must update
    `check_password`/`set_password` to use the new helper and implement
    `needs_rehash` if they want automatic legacy rehash. The plugin's existing
    calls continue to work as long as the interface methods remain.
- Keep `password` / `salt` read-only synonyms and `_properties` unchanged.
  Remember `doSetProperty` truncates strings in `_properties` to column length
  (`plugin.py:693-700`), but password is not a property; the model column type
  itself must be widened.

### 4.3 Runtime failure handling

If `cryptography` was built against OpenSSL <3.2.0 or FIPS is enabled, creating
`Argon2id` raises `UnsupportedAlgorithm`. Decide policy explicitly:

- In `set_password`/`hash_password` (new user or password change): fail loudly
  (do not silently store an insecure SHA-1) or fall back to a documented
  supported algorithm (e.g. `Scrypt`/`PBKDF2HMAC` with its own format). A startup
  check/readme requirement to use wheels or OpenSSL >=3.2 is preferable.
- In `authenticateCredentials` verify path: if stored hash is Argon2id and
  runtime cannot support it, log an error and fail closed (`False`), not crash
  with a 500? At minimum ensure the failure is observable; silently returning
  False for all users is bad operationally.
- During legacy-to-Argon2id rehash, catch hashing errors and log a warning
  without rejecting a valid legacy login; the legacy hash remains and can be
  retried next login. Do not let an `UnsupportedAlgorithm`/`HashingError`
  propagate through `graceful_recovery` as an authentication failure.

---

## 5. Legacy salted SHA-1 verification shim

Legacy formula must be reproduced exactly (`model.py:150-161`):

```python
from hashlib import sha1
import hmac

def verify_legacy(password: str, stored: str, salt: str | None) -> bool:
    if not stored or not salt or len(stored) != 40:
        return False
    try:
        int(stored, 16)
    except ValueError:
        return False
    expected = sha1((password + salt).encode()).hexdigest()
    return hmac.compare_digest(expected, stored)
```

Facts and safeguards:

- Legacy stored value is 40 lowercase hex chars; old salt is 12 ASCII letters
  created with `random.sample` (not secure PRNG, but needed for verification).
  The salt must be present; if missing, fail closed rather than treating it as
  unsalted.
- Use `hmac.compare_digest` instead of `==`.
- Distinguish formats by prefix: new hashes start with `$argon2id$`; legacy
  hashes are 40-char hex without `$`. Reject anything else (fail closed).
- Preserve legacy Unicode behavior: original code does `(password +
  self.salt).encode()` (UTF-8 default); keep the same concatenation/encoding
  for legacy verification. For new hashes encode plaintext as UTF-8 directly.
- `verify_password` dispatcher in `User.check_password`:
  - if stored starts with `$argon2id$` (or more generally `$argon2`):
    `verify_argon2`; catch `InvalidKey` -> `False`;
  - else if legacy shape: `verify_legacy`;
  - else return `False`.
- Never use `sha1` for new hashes. Keep the legacy shim only during migration;
  once database contains no legacy hashes (or after forced resets/cleanup), it
  can be removed in a future major release.

---

## 6. Transparent rehash-on-login: feasibility and exact design

### 6.1 Is it possible? Yes

Yes. Verification requires the plaintext, and the only place it exists for an
existing user is during login:

```
Products.PlonePAS / PAS login
  -> Plugin.authenticateCredentials(credentials)        plugin.py:311-324
       login = credentials.get("login")
       password = credentials.get("password")
       session = Session()
       user = session.query(self.user_class).filter_by(login=login).first()
       if user is not None and user.check_password(password):
           return (user.zope_id, user.login)
```

`doChangeUser`/`addUser` know the new plaintext too and must always create
Argon2id hashes via `set_password`, so new/changed passwords start modern.

### 6.2 Concrete code path and transaction behavior

Recommended design:

1. **Model** (`model.User`):
   - `check_password(password)` = dispatcher described in §5; **no DB commit**,
     just returns bool.
   - `needs_rehash()` returns True if stored value is legacy SHA-1 (or missing
     Argon2id), or if stored PHC parameters differ from current configured
     Argon2id constants.
   - `set_password(password)` computes new Argon2id PHC and assigns
     `_password`, sets `_salt = None` (or `""`).
2. **Plugin** (`Plugin.authenticateCredentials`):

```python
if user is not None and user.check_password(password):
    needs_rehash = getattr(user, "needs_rehash", None)
    if callable(needs_rehash) and needs_rehash():
        try:
            user.set_password(password)
        except Exception:
            logger.exception(
                "Password rehash failed for user %s; login continues",
                user.zope_id,
            )
    return (user.zope_id, user.login)
```

3. **When/how it is committed:**
   - `Session()` is the named scoped session; `z3c.saconfig`'s
     `GloballyScopedSession.sessionFactory()` registers it with
     `zope.sqlalchemy.register(session)`
     ([source](https://github.com/zopefoundation/z3c.saconfig/blob/master/src/z3c/saconfig/utility.py)).
   - The query in `authenticateCredentials` causes `ZopeTransactionEvents`
     (`after_begin`/`after_attach`) to join the session to the current Zope
     transaction. Mutating the attached `user` in `set_password` marks the ORM
     object dirty.
   - At the end of a successful Zope request, the transaction manager commits:
     `SessionDataManager.tpc_begin()` calls `session.flush()` (which emits the
     `UPDATE users SET password=?, salt=? WHERE id=?`), `after_flush` marks the
     session changed, and `tpc_vote()` commits the SQLAlchemy transaction
     ([zope.sqlalchemy datamanager.py](https://github.com/zopefoundation/zope.sqlalchemy/blob/master/src/zope/sqlalchemy/datamanager.py)).
   - **Do not call `session.commit()` or `transaction.commit()` inside
     `authenticateCredentials`.** A SQLAlchemy session commit is forbidden by
     `ZopeTransactionEvents.before_commit` outside the transaction manager
     (`"Transaction must be committed using the transaction manager"`), and
     `transaction.commit()` would commit the whole request (SQL + ZODB) in the
     middle of authentication, breaking request atomicity and two-phase commit
     ordering.
   - If the request transaction aborts after authentication (e.g. later error),
     the rehash UPDATE rolls back; the legacy hash remains and the next
     successful login retries. That is safe and desirable.
   - If login code runs outside a Zope request (unit tests/scripts), the caller
     must commit the transaction (or use `session.flush()`/`transaction.commit()`
     explicitly) for the rehash to persist. Existing `ZopeTestCase` tests in
     `tests/basetestcase.py` do not commit after every setup call, so new tests
     should commit and start a fresh transaction/session to assert persistence.
   - **Do not call `session.flush()` inside the `try` in
     `authenticateCredentials` and let `SQLAlchemyError` escape**: the method is
     decorated with `@graceful_recovery(log_args=False)` (`plugin.py:312`,
     `plugin.py:88-142`), which catches `SQLAlchemyError` and returns `None`.
     That would turn a valid legacy login into an authentication failure if the
     database write failed. Let the normal request transaction handle DB
     errors; catch only hashing errors around `set_password` (as above) so a
     rehash failure does not deny a valid login. Note that if the schema upgrade
     was not applied, the commit at request end can fail on PostgreSQL/MySQL;
     this is why the schema migration is mandatory, not optional.
   - Concurrency: two simultaneous logins for the same legacy user may both
     compute an Argon2id hash and both UPDATE; both hashes are valid for the
     same plaintext, last writer wins. No row-level optimistic lock is needed
     for security; the next login verifies whichever valid hash is stored.
     No password is stored/logged; avoid logging `password`.

### 6.3 Alternative location (not recommended but feasible)

Putting the `set_password(password)` call inside `User.check_password` when a
legacy hash verifies would also work (same session/transaction mechanism) and
would require no plugin edit for the default model. It is less clean because
`check_password` becomes a mutating method, custom models overriding
`check_password` would not get the behavior, and callers outside a transaction
might not realize a write occurred. The plugin-level `needs_rehash` hook is
explicit, preserves the interface contract, and keeps custom model behavior
opt-in.

### 6.4 Offline conversion

**Not possible.** Existing hashes are salted SHA-1 of
`password + per-user salt` — a one-way function with high entropy per user.
Without the plaintext you cannot compute an Argon2id hash of the original
password. A GenericSetup upgrade step/migration script can:
- alter/widen the database schema;
- inspect/count legacy hashes, set flags, or force password resets;
but it cannot produce valid Argon2id hashes for existing users. Rehash must
happen lazily when the user next supplies the plaintext at login (or via a
forced password reset flow). OWASP also discusses "upgrade method two" of
wrapping old hashes as input to a stronger algorithm; that does not give a
direct new password hash, leaves a password-equivalent legacy hash usable, and
is not recommended here. Users who never log in stay on SHA-1 until forced to
reset or expire (document this).

---

## 7. GenericSetup upgrade-step options and limitations

### 7.1 How GenericSetup upgrade steps work (primary source)

`Products.GenericSetup 5.2` (checked source from its PyPI wheel/sdist):

- ZCML meta-directives in `Products/GenericSetup/meta.zcml`:
  - `<genericsetup:upgradeStep ... />` (standalone)
  - `<genericsetup:upgradeSteps ...>` containing nested
    `<genericsetup:upgradeStep ... />` and `<genericsetup:upgradeDepends ... />`
- Directive schema in `Products/GenericSetup/zcml.py`:
  `IUpgradeStepsDirective` has `source`, `destination`, `sortkey`, `profile`
  (required); `IUpgradeStepsStepSubDirective` has `title` (required),
  `description`, `handler` (required), `checker` (optional).
- `UpgradeStep.doStep(tool)` calls `self.handler(tool)`
  (`Products/GenericSetup/upgrade.py`), i.e. **the handler receives the
  `portal_setup` SetupTool (not the import context used by profile import
  steps)**. Handlers typically use acquisition/getToolByName or utilities; for
  `z3c.saconfig`, resolve the named scoped session/utility from the component
  registry rather than assuming a database connection exists.
- Profile metadata version lives in `profiles/<name>/metadata.xml`:
  `ProfileMetadata` parses `<metadata><version>...</version></metadata>`.
  `ProfileImportedEvent` subscriber sets the last applied profile version from
  that metadata on full profile import (`Products/GenericSetup/events.py`).
- Upgrades are applied by `portal_setup.upgradeProfile(profile_id)` or the
  ZMI Upgrades screen (`manage_upgrades` / `manage_doUpgrades`). `upgradeProfile`
  refuses if the profile's last version is `unknown`; `listUpgrades` uses the
  recorded last version. `UpgradeDepends` can re-run import steps from a
  profile (`import_steps`, `import_profile`, `run_deps`, `purge`) as an upgrade
  dependency.
- Plone 6.2 itself uses this pattern extensively, e.g.
  `<gs:upgradeSteps profile="Products.CMFPlone:plone" source="6206"
  destination="6207">` with `<gs:upgradeStep ... handler="..."/>`
  (`plone.app.upgrade 4.1.3`, `plone/app/upgrade/v62/configure.zcml`).

### 7.2 Applying this to `pas.plugins.sqlalchemy`

The registered profile `default` is package-qualified as
`pas.plugins.sqlalchemy:default`. There is currently no `metadata.xml` in
`profiles/install`, so no profile version has ever been recorded on existing
installations.

Recommended additions:

- Add `profiles/install/metadata.xml` with a version (for example `<version>2</version>`
  or a date/sequence matching the project's convention).
- Add an upgrade step in `configure.zcml` (or a dedicated included ZCML file):

```xml
<configure xmlns="http://namespaces.zope.org/zope"
           xmlns:genericsetup="http://namespaces.zope.org/genericsetup">
  <genericsetup:upgradeStep
      title="Widen users.password for Argon2id PHC hashes"
      description="Alter users.password from String(64) to String(255) where needed."
      profile="pas.plugins.sqlalchemy:default"
      source="1"
      destination="2"
      handler="pas.plugins.sqlalchemy.upgrades.widen_password_column"
  />
</configure>
```

(or nested `<genericsetup:upgradeSteps source="1" destination="2">` with
multiple steps; a `checker` can make the step appear/run only when applicable).

Handler implementation requirements:

- Resolve the database from the configured `z3c.saconfig` named session/engine
  (`pas.plugins.sqlalchemy`). If the connection/session is not configured
  (`ComponentLookupError` / missing utility), log a clear message and skip
  rather than failing unrelated add-on installation (consistent with the
  existing plugin's no-DB-at-install behavior).
- Make the step **idempotent** and inspect current column state via SQLAlchemy
  `inspect(engine).get_columns("users")` (or equivalent) before DDL; skip if
  already >=255.
- Handle dialect differences:
  - PostgreSQL: `ALTER TABLE users ALTER COLUMN password TYPE VARCHAR(255)`;
  - MySQL/MariaDB: `ALTER TABLE users MODIFY password VARCHAR(255) NULL`;
  - SQLite: `VARCHAR(64)` does not enforce length (TEXT affinity); either
    no-op (recommended; verify SQLAlchemy declared type only affects DDL) or
    rebuild the table if you need metadata/DDL consistency. Do not assume
    `ALTER COLUMN` works on SQLite.
  - Use SQLAlchemy DDL/connections carefully relative to the Zope transaction;
    DDL on MySQL may implicitly commit, so idempotent checks are essential.
- If custom user models are configured via the plugin's `user_model` property,
  their table/model definition must also use `String(255)` (the upgrade step
  can only reliably alter the default `users` table; document this for custom
  model owners).
- Tests should include a non-SQLite check or a test asserting the model column
  length is 255; in-memory SQLite alone will not catch a `String(64)` mismatch.

### 7.3 Limitations and edge cases

1. **No offline password conversion** (see §6.4). The upgrade step only migrates
   schema; legacy rows remain verifiable through the shim and are rehashed on
   login.
2. **Existing installs have unknown recorded profile version.** Because the
   old profile had no `metadata.xml`, `portal_setup.getLastVersionForProfile`
   returns `unknown`; GenericSetup's `upgradeProfile()` refuses profiles with
   unknown version, and `hasPendingUpgrades()` ignores unknown profiles. Simply
   shipping a versioned profile + upgrade step may not make the step appear
   automatically to upgrades from 0.5.
   Mitigations:
   - document/set the baseline profile version before upgrading, or
   - use a `source="*"` step (matches any source including unknown in
     `_version_matches`, but `upgradeProfile` still refuses unknown); or
   - allow reinstall / add an idempotent schema check in the install/reinstall
     handler (keeping the no-DB-config fail-soft behavior), or a documented
     `bin/instance run`/manual SQL migration; or
   - ship a one-off `upgrade` profile/step that users explicitly run, and
     document the exact command/UI path.
   Whichever route is chosen, release notes must tell existing operators how to
   run the schema change.
3. **Database may be unavailable at profile import/upgrade time.** Existing
   docs/changelog require installation not to expect a configured connection
   ("do not expect a configured database connection on plugin install time").
   A GenericSetup upgrade handler must handle missing connection gracefully and
   log/report that the schema change still needs to be run when the connection
   is configured. Multi-site / site-scoped database configurations also mean
   the handler should resolve the configured utility/site engine rather than
   assume a single global database.
4. **GenericSetup is configuration/site migration, not a general SQL migration
   framework.** It has no schema diff/Alembic support; the project must write
   dialect-aware DDL or use SQLAlchemy inspection. `create_all` does not alter
   existing columns. Transactional atomicity of DDL differs by database
   (MySQL DDL implicit commit), so the step must be rerunnable/idempotent.
5. **Custom models/tables** cannot be auto-discovered/migrated safely; their
   owners must update column types and hashing methods according to the
   documented contract.
6. **Do not put password rehashing in an upgrade step**; it has no plaintext.

---

## 8. Breaking-change documentation / migration notes

Even with the transparent rehash path, document this as a breaking change in
`CHANGES.rst`/`README.rst` for the 1.0.0 release:

- **Storage format and schema**: `users.password` changes from 40-char salted
  SHA-1 hex to Argon2id PHC string (~97 chars); `users.password` must be widened
  (`String(64)` -> `String(255)` on model and existing databases);
  `users.salt` is legacy-only and cleared/ignored for new hashes. Old SHA-1
  values are still verified by the compatibility shim and rehashed on successful
  login. Users who never log in remain on SHA-1 until login or forced reset;
  recommend expiring/resetting inactive accounts if that matters.
- **No offline conversion**: there is no way to convert existing hashes without
  plaintext; the GenericSetup upgrade step only performs schema migration.
  Existing installations without recorded profile metadata/version may need a
  manual/reinstall migration path; include exact instructions.
- **Dependencies / runtime**: new requirement `cryptography>=45.0.1` (use wheels
  or OpenSSL >=3.2.0 for Argon2id; FIPS builds cannot use Argon2id and must
  choose a documented fallback). Plone 6.2 / Python 3.10–3.14 compatibility;
  `argon2-cffi` alternative if avoiding OpenSSL dependency.
- **Model/API contract**: `IPasswordAware.check_password` and `set_password`
  remain required and constant-time verification is used; `encrypt()` now
  returns an Argon2id PHC string rather than SHA-1 hex; `generate_salt()` is
  compatibility API and the salt is embedded in the PHC string. Custom user
  models that override password methods or column types must update them
  (subclassing default `User` inherits the implementation; implement
  `needs_rehash` for automatic rehash).
- **If a deployment cannot migrate schema/custom models** (or cannot accept
  `cryptography` OpenSSL requirements): fallback options are
  `argon2-cffi` (same PHC length/schema change still required) or `bcrypt`
  (60 chars fits existing `String(64)`, but OWASP legacy-only and 72-byte input
  limit); otherwise disable legacy SHA-1 verification and require all users to
  reset passwords (which is a breaking authentication change). Because the
  schema change is simple and transparent rehash-on-login is feasible, the
  recommended path is Argon2id + schema upgrade + legacy shim + lazy rehash.

---

## Sources (accessed 2026-12-18)

Primary docs/specs:

- OWASP Password Storage Cheat Sheet:
  https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html
- `cryptography` KDF docs (Argon2id, Scrypt, PBKDF2HMAC):
  https://cryptography.io/en/latest/hazmat/primitives/key-derivation-functions/
- `cryptography` changelog (44.0.0 Argon2id/OpenSSL 3.2; 45.0.0 PHC helpers;
  47.0.0; 49.0.0 wheel removals; 51.0.0/51.0.1):
  https://cryptography.io/en/latest/changelog/
- `cryptography` installation/OpenSSL/wheels:
  https://cryptography.io/en/latest/installation/
- `cryptography` Rust backend `kdf.rs` (constant-time compare, FIPS/OpenSSL
  guard):
  https://github.com/pyca/cryptography/blob/main/src/rust/src/backend/kdf.rs
- `argon2-cffi` API docs:
  https://argon2-cffi.readthedocs.io/en/stable/api.html
- Plone 6.2 upgrade docs (Python 3.14):
  https://6.docs.plone.org/backend/upgrading/version-specific-migration/upgrade-to-62.html
- `Products.GenericSetup` source/docs (5.2):
  https://productsgenericsetup.readthedocs.io/en/latest/ and
  https://github.com/zopefoundation/Products.GenericSetup/tree/master/src/Products/GenericSetup
  (`meta.zcml`, `zcml.py`, `upgrade.py`, `tool.py`, `events.py`,
  `metadata.py`)
- `z3c.saconfig` README/source:
  https://github.com/zopefoundation/z3c.saconfig/blob/master/src/z3c/saconfig/utility.py
- `zope.sqlalchemy` data manager/README:
  https://github.com/zopefoundation/zope.sqlalchemy/blob/master/src/zope/sqlalchemy/datamanager.py

Package metadata/current releases (PyPI JSON):
- https://pypi.org/pypi/cryptography/json (`51.0.1`)
- https://pypi.org/pypi/argon2-cffi/json (`25.1.0`)
- https://pypi.org/pypi/argon2-cffi-bindings/json (`26.2.0`)
- https://pypi.org/pypi/bcrypt/json (`5.1.0`)
- https://pypi.org/pypi/Plone/json (`6.2.4`; `6.2.0`)
- https://pypi.org/pypi/Products.CMFPlone/json (`6.2.4`; `6.2.0`)
- https://pypi.org/pypi/Products.GenericSetup/json (`5.2`)
- https://pypi.org/pypi/z3c.saconfig/json (`2.1`)

Repository files (worktree `/tmp/opencode/pas-research/03`):
- `src/pas/plugins/sqlalchemy/model.py` (User columns and hashing methods)
- `src/pas/plugins/sqlalchemy/plugin.py` (auth path, set_password calls,
  session wiring, graceful_recovery)
- `src/pas/plugins/sqlalchemy/interfaces.py` (`IPasswordAware`,
  `IEncryptedPasswordAware`, `IUser`)
- `src/pas/plugins/sqlalchemy/setup_db.py`, `setuphandlers.py`,
  `configure.zcml`, `profiles/install/import_steps.xml`
- `src/pas/plugins/sqlalchemy/tests/basetestcase.py`,
  `tests/test_usermanager.py`

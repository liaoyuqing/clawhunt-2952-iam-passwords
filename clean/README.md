# IAM password service (ClawHunt 2952)

bcrypt password hashing, a centrally-defined password policy with machine-readable rule codes,
a five-entry password history window, and a change-password endpoint that refuses to write anything
until the old password has been verified. Built with FastAPI, SQLAlchemy 2 and Alembic; it runs
against SQLite for local work and PostgreSQL 16 in the delivered evidence.

Everything in this repository is synthetic: the accounts, mobile numbers and passwords in the tests
are generated values, and the weak-password list ships with the package as a static public word list.

## Layout

```
app/core/config.py                 pydantic-settings, environment driven (APP_* prefix)
app/core/db.py                     engine/session factory, get_db dependency
app/core/clock.py                  utcnow() and ensure_utc() for tz-safe comparisons
app/iam/models.py                  User (iam_users) and PasswordHistory (password_history)
app/iam/passwords.py               prehash, hash, verify, needs_rehash, validate_password
app/iam/weak_list.py               packaged weak-password list loader (read once per process)
app/iam/data/weak_passwords.txt    9480 distinct weak entries, one per line
app/iam/service.py                 authenticate / record_password_history / change_password
app/iam/router.py                  POST /api/iam/login, GET /api/iam/me, POST /api/iam/me/password
app/iam/integration/sessions.py    session revocation seam (in-memory stub, see Integration)
alembic/versions/                  schema migration 20261213_0001
tests/iam/                         the four acceptance scenarios, one module each
docs/evidence/                     raw command output captured while validating this delivery
```

## Why the password is hashed with SHA-256 before bcrypt

bcrypt stops reading its password argument after 72 bytes. Two different passwords that share the
first 72 bytes therefore produce byte-identical hashes and each one authenticates the other account:
a real authentication bypass that is easy to miss because both passwords look distinct in a form.

`app/iam/passwords.prehash()` removes that cliff before bcrypt is reached:

```python
def prehash(password: str) -> bytes:
    return base64.b64encode(hashlib.sha256(password.encode("utf-8")).digest())
```

base64 of a SHA-256 digest is always 44 bytes: short enough to stay under the bcrypt limit for any
input length, still carrying the entropy of the whole password, and still plain ASCII so no NUL byte
reaches the C implementation. The 72-byte limit moves from "the password" to "the digest", where it
can no longer create a collision between two distinct user passwords.

The tradeoff is explicit: the stored hash is now bcrypt(SHA-256(password)), so any other system that
must verify these hashes has to apply the same pre-hash first. `docs/evidence/` records the control
experiment that reproduces the raw-bcrypt collision, so the reason for the extra step is verifiable
rather than folklore.

## Password policy

`app/iam/passwords.validate_password(user, new_password)` returns **every** rule that fails, never just
the first one, so a client can render all corrections in a single round trip. Codes are ordered by
`RULE_ORDER` for a stable response:

| code | rule |
| --- | --- |
| `too_short` | shorter than `APP_PASSWORD_MIN_LENGTH` (default 10) |
| `too_long` | longer than `APP_PASSWORD_MAX_LENGTH` (default 64) |
| `too_simple` | fewer than 3 of {upper, lower, digit, symbol} |
| `contains_identity` | contains the username, or the last 6 digits of the mobile number, case-insensitively |
| `weak_list` | matches an entry in the packaged weak-password list (trimmed, case-insensitive) |
| `reused` | matches the current password or any of the last 5 historical hashes |

`PWD_RULE_CODES` is the single source of truth for the enum; the tests assert a two-way set equality
between it and the set of codes exercised by the suite, so a new rule cannot be added without a test.

History matching calls `bcrypt.checkpw` for the current password plus every row in the window, without
early exit: the number of comparisons depends only on the window size, not on where a match happens,
so timing does not reveal the position of a reused password.

## Endpoints

`POST /api/iam/login` -> `{ "access_token": "...", "token_type": "bearer", "must_change_password": false, "password_rehashed": false }`.
A successful login is also the only place where a stale hash is upgraded:

```python
verification = verify_password(password, user.password_hash)
if not verification.password_ok:
    raise InvalidCredentials()
if verification.needs_rehash:
    user.password_hash = hash_password(password)
    user.password_rehashed_at = utcnow()
    db.commit()
```

`POST /api/iam/me/password` accepts `{ "old_password": "...", "new_password": "..." }` and answers:

- `200` with `{ "password_changed_at": "...", "revoked_sessions": 2 }` on success; the old hash is
  appended to the history window, `must_change_password` is cleared and other sessions are revoked;
- `400` with `{ "detail": { "code": "OLD_PASSWORD_MISMATCH" } }` when the old password is wrong;
- `422` with `{ "detail": { "code": "PASSWORD_POLICY_VIOLATION", "codes": ["too_simple", "reused"] } }`
  when the new password breaks the policy, every failing code included;
- `401` with `UNAUTHENTICATED` when the bearer token is missing or unknown.

Ordering matters: the old password is verified first, the new password is validated second, and only
then is anything written. Both rejection paths leave `password_history`, `password_changed_at` and
`updated_at` untouched, which is what AC4 asserts field by field.

## Data model

`iam_users` carries `password_hash`, `password_changed_at`, `password_rehashed_at`, `must_change_password`
plus the tenant columns (`org_id`, `site_id`, audit columns, soft-delete `deleted_at`).
`password_history` stores `(user_id, password_hash, created_at)` with index
`ix_password_history_created_at(user_id, created_at)`, capped at `APP_PASSWORD_HISTORY_LIMIT` rows per
user. Trimming happens right after each insert inside the same transaction, and the new history row is
stamped with `now()` (advanced by at least one microsecond when the clock does not move) so a burst of
changes cannot produce two rows with the same timestamp and a non-deterministic window.

## Configuration

| variable | default | meaning |
| --- | --- | --- |
| `APP_BCRYPT_COST` | `12` | bcrypt cost used for new hashes; a stored hash below it is upgraded on login |
| `APP_DATABASE_URL` | sqlite file under `var/` | SQLAlchemy URL used by the app and by Alembic |
| `APP_PASSWORD_MIN_LENGTH` | `10` | lower bound accepted by the policy |
| `APP_PASSWORD_MAX_LENGTH` | `64` | upper bound accepted by the policy |
| `APP_PASSWORD_HISTORY_LIMIT` | `5` | number of hashes kept per user |
| `APP_ACCESS_TOKEN_TTL_SECONDS` | `1800` | lifetime of an issued access token |

Nothing reads a database URL or a cost from a file: `app/core/config.py` binds the environment only,
and `.env.example` documents the names without containing any real credential.

## Running it

```bash
python -m pip install -r requirements-dev.txt
alembic upgrade head
pytest -q -p no:randomly
```

The suite defaults to an in-memory SQLite database. To run the same tests against PostgreSQL 16, point
`TEST_DATABASE_URL` at a scratch database and run the migration first; the evidence logs in
`docs/evidence/` were produced that way and record the engine version reported by the server.
Cost is pinned to 4 in tests through `APP_BCRYPT_COST` (the conftest sets it before the settings cache
is populated) so the suite stays fast while production keeps 12.

## Test coverage

| module | scenario |
| --- | --- |
| `tests/iam/test_passwords.py` | each of the five rejection rules and its code, all failing codes returned together, empty list for a strong password, enum two-way equality, weak-list quality, identity matching, hash format and salt randomness, the 72-byte separation |
| `tests/iam/test_login_rehash.py` | cost 10 -> 12 upgrade on the next successful login, no upgrade on a wrong password, no write when the cost already matches |
| `tests/iam/test_change_password.py` | wrong old password -> 400 with zero writes, policy violation -> 422 with all codes, success -> 200 plus history row, flag cleared, revocation called once |
| `tests/iam/test_history_window.py` | seven changes leave exactly five rows, evicted passwords become reusable, in-window reuse rejected, comparison count independent of match position |

`scripts/reverse_control.py` mutates the implementation four ways (drop the pre-hash, drop the login
upgrade, return only the first rule, write before verifying the old password) and asserts the suite
turns red for each one, so the acceptance tests are shown to be sensitive to the defects they claim to
catch rather than passing by construction.

## Integration

Session revocation is isolated in `app/iam/integration/sessions.py`:
`revoke_other_sessions(db, user_id, current_token=None)` is called exactly once by `change_password`.
The module currently keeps sessions in process memory so this work can be merged before the ACL
service exists; swapping it for the real session store is a single import change and the test that
counts the call keeps guarding the seam.

## Security notes

- plaintext passwords never reach the database, the history table or the log lines;
- unknown usernames are still verified against a dummy hash so a login attempt costs the same either way;
- a malformed stored hash fails closed (`password_ok=False`) instead of raising;
- the weak-password list is data, not code: it is loaded once per process through `importlib.resources`.

# 04 — GitHub Actions CI with SQLite, PostgreSQL, and MySQL for Plone 6.2

Research date: 2026-12-18. Primary-source findings and a proposed workflow shape for
`pas.plugins.sqlalchemy` on branch `python3` / PRs to `master`.

## Executive summary

- Follow the current official Plone 6.2 addon template (`cookieplone-templates`
  `backend_addon`): GitHub Actions with `actions/checkout@v7`, `uv` setup via
  `plone/meta`'s `setup_backend_uv@2.x` composite action (currently
  `astral-sh/setup-uv@v10.4.2`), Plone release constraints through `mxdev`, and
  reusable `plone/meta@2.x` workflows for lint / pytest / coverage. The generated template
  triggers on every `push`; this repo needs the trigger narrowed to `python3` pushes and
  PRs targeting `master`.
- Run SQLite in-memory as the default, all-Python-versions test job. Run PostgreSQL and
  MySQL in dedicated Ubuntu jobs with GitHub Actions `services:` containers, pinned to
  maintained image majors: **`postgres:18`** (current supported PostgreSQL majors are
  15–19; 14 reached EOL on 2026-11-12) and **`mysql:8.4`** (LTS; `9.7` is the newer LTS,
  `8.0` moved to Oracle Sustaining Support on 2026-04-21).
- Use explicit drivers: `psycopg[binary]` with SQLAlchemy URL
  `postgresql+psycopg://...`, and `PyMySQL[rsa]` with
  `mysql+pymysql://...?charset=utf8mb4` (or `mysqlclient` + `mysql+mysqldb://`).
  SQLAlchemy's bare `postgresql://` defaults to psycopg2 and bare `mysql://` defaults to
  mysqlclient, so the driver is explicit in URLs.
- Pass the database URL into the test layer through one environment variable convention,
  e.g. `TEST_DATABASE_URL`; unset means `sqlite:///:memory:`. The test layer creates the
  engine with `z3c.saconfig.EngineFactory(url)()` and calls
  `Base.metadata.create_all(engine)` before tests and `Base.metadata.drop_all(engine)` on
  tearDown. No ZCML/component change is needed: the existing tests already register a
  `GloballyScopedSession(bind=engine)` under the named utility
  `pas.plugins.sqlalchemy`.
- Required checks: avoid `paths` filters on the required workflow so checks always report;
  use a stable final gate job (e.g. `CI`) with `if: always()` and `needs:` on lint, SQLite
  matrix, coverage, PostgreSQL, and MySQL, then require that single check on `master`.
  Requiring matrix job names also works but check names change as the Python/DB matrix
  changes.

## 1. Current Plone 6.2 addon CI conventions (primary sources)

### Official `cookieplone-templates` backend addon

Inspected at commit
[`6d1b1fa`](https://github.com/plone/cookieplone-templates/tree/6d1b1fa02342c8e4f113313e39080b5423ad20f6)
on 2026-12-18.

- The generated backend addon CI lives under
  `templates/ci/gh_backend_addon/{{ cookiecutter.__folder_name }}/workflows/`
  (`main.yml`, `config.yml`, `changelog.yml`) plus
  [`dependabot.yml`](https://github.com/plone/cookieplone-templates/blob/6d1b1fa02342c8e4f113313e39080b5423ad20f6/templates/ci/gh_backend_addon/%7B%7B%20cookiecutter.__folder_name%20%7D%7D/dependabot.yml).
- `main.yml` currently has only:
  ```yaml
  on:
    push:
    workflow_dispatch:
  ```
  It defines jobs `config`, `lint`, `test` (matrix over Python and Plone versions),
  `coverage`, and a final `report` job with `if: ${{ always() }}` that writes a job-result
  summary. See the
  [template main workflow](https://github.com/plone/cookieplone-templates/blob/6d1b1fa02342c8e4f113313e39080b5423ad20f6/templates/ci/gh_backend_addon/%7B%7B%20cookiecutter.__folder_name%20%7D%7D/workflows/main.yml).
- `lint`, `test`, and `coverage` delegate to reusable workflows
  `plone/meta/.github/workflows/backend-lint.yml@2.x`,
  `backend-pytest.yml@2.x`, and `backend-pytest-coverage.yml@2.x`. The Plone template's
  `versions.gha_version_plone_meta` is `2.x`
  ([config](https://github.com/plone/cookieplone-templates/blob/6d1b1fa02342c8e4f113313e39080b5423ad20f6/cookieplone-config.json)).
- `dependabot.yml` runs weekly `github-actions` updates.
- `changelog.yml` uses towncrier and currently targets branch `main` (`branches: [main]`,
  `base-branch: main`). This repository's default branch is `master`, so if the changelog
  workflow is adopted its branch values must be changed to `master`.
- The official template's supported Python list is currently
  `["3.10", "3.11", "3.12", "3.13"]`
  ([`cookieplone.json`](https://github.com/plone/cookieplone-templates/blob/6d1b1fa02342c8e4f113313e39080b5423ad20f6/templates/add-ons/backend/cookieplone.json)),
  while current `cookieplone-config.json` has `backend_python: "3.14"`. Plone 6.2's own
  upgrade notes say 6.2 added support for Python 3.14
  ([Plone 6.2 upgrade docs](https://6.docs.plone.org/_sources/backend/upgrading/version-specific-migration/upgrade-to-62.md)),
  and `Plone 6.2.4` on PyPI declares `Requires-Python >=3.10`
  ([PyPI](https://pypi.org/pypi/Plone/json)). However `z3c.saconfig` **2.1** requires
  Python `>=3.11` and dropped 3.10
  ([PyPI](https://pypi.org/pypi/z3c.saconfig/json),
  [2.1 changelog](https://raw.githubusercontent.com/zopefoundation/z3c.saconfig/f317e2fc026a12170b4f2da670389650168be745/CHANGES.rst)).
  Therefore the CI Python matrix must be coordinated with the packaging decision in
  ticket 05: with latest `z3c.saconfig`, use 3.11–3.14; keeping 3.10 would require an
  explicit older `z3c.saconfig` constraint. The proposed workflow below uses 3.11–3.14 and
  notes how to adjust.

### Action versions and install/cache convention

Inspected current official template / Plone meta at
[`plone/meta` `2.x` commit `a4d4792`](https://github.com/plone/meta/tree/a4d479201c603051d05ea1db778f4515a4704a55)
and current action releases on 2026-12-18:

| Action | Current version | Source |
| --- | --- | --- |
| `actions/checkout` | `v7.0.1` (template uses `v7`, with `persist-credentials: false`) | [release](https://github.com/actions/checkout/releases/tag/v7.0.1), [meta workflow](https://github.com/plone/meta/blob/a4d479201c603051d05ea1db778f4515a4704a55/.github/workflows/backend-pytest.yml) |
| `actions/setup-python` | `v7.1.0` (not used by Plone template; alternative for pip/tox jobs) | [release](https://github.com/actions/setup-python/releases/tag/v7.1.0), [action.yml](https://github.com/actions/setup-python/blob/main/action.yml) |
| `actions/cache` | `v6.1.0` (not needed when using setup-uv or setup-python cache) | [release](https://github.com/actions/cache/releases/tag/v6.1.0), [template config](https://github.com/plone/cookieplone-templates/blob/6d1b1fa02342c8e4f113313e39080b5423ad20f6/cookieplone-config.json) |
| `astral-sh/setup-uv` | `v10.4.2` | [release](https://github.com/astral-sh/setup-uv/releases/tag/v10.4.2), [meta action](https://github.com/plone/meta/blob/a4d479201c603051d05ea1db778f4515a4704a55/.github/actions/setup_backend_uv/action.yml) |
| `actions/upload-artifact` | `v7.0.2` (only if uploading coverage/artifacts) | [release](https://github.com/actions/upload-artifact/releases/tag/v7.0.2) |
| `dorny/paths-filter` | `v4.0.3` (template config job; avoid on required workflow) | [template config](https://github.com/plone/cookieplone-templates/blob/6d1b1fa02342c8e4f113313e39080b5423ad20f6/cookieplone-config.json) |

`plone/meta/.github/actions/setup_backend_uv@2.x` does:

```yaml
- uses: astral-sh/setup-uv@v10.4.2
  with:
    python-version: ${{ inputs.python-version }}
    cache-python: true
    enable-cache: true
    cache-suffix: "optional-suffix"
    cache-dependency-glob: |
      **/pyproject.toml
      **/uv.lock
- run: make install
  env:
    PYTHON_VERSION: ${{ inputs.python-version }}
    PLONE_VERSION: ${{ inputs.plone-version }}
```

Source: [`setup_backend_uv/action.yml`](https://github.com/plone/meta/blob/a4d479201c603051d05ea1db778f4515a4704a55/.github/actions/setup_backend_uv/action.yml).

The generated addon `Makefile` resolves dependencies against Plone's constraints file and
uses uv:

```make
requirements-mxdev.txt: pyproject.toml mx.ini
	echo '-c https://dist.plone.org/release/$(PLONE_VERSION)/constraints.txt' > requirements.txt
	uvx 'mxdev[uv]' -c mx.ini
...
uv pip install -r requirements-mxdev.txt
```

Source: [template Makefile](https://github.com/plone/cookieplone-templates/blob/6d1b1fa02342c8e4f113313e39080b5423ad20f6/templates/add-ons/backend/%7B%7B%20cookiecutter.__folder_name%20%7D%7D/Makefile).
The Plone 6.2.4 constraints URL is reachable (`HTTP 200`):
<https://dist.plone.org/release/6.2.4/constraints.txt>.

If the project uses plain pip/tox instead of uv, `actions/setup-python@v7.1.0` supports
`cache: pip` (`action.yml` input) and `actions/cache@v6.1.0` can cache `~/.cache/pip`.
GitHub's caching docs note caches are scoped by branch/tag and restored contents must be
treated as untrusted input (never cache secrets)
([dependency caching docs](https://docs.github.com/en/actions/concepts/workflows-and-actions/dependency-caching)).
`setup-uv`'s `enable-cache` uses the GitHub Actions cache automatically; its
`cache-dependency-glob` should include `pyproject.toml` / `uv.lock` (and requirements /
constraints files if generated) ([setup-uv README](https://github.com/astral-sh/setup-uv/blob/main/README.md)).

### Reusable workflow commands

`plone/meta@2.x` reusable workflows currently run:

- **Lint** (`backend-lint.yml`): `uvx ruff@... format --diff`, `uvx ruff@... check --diff`,
  `uvx zpretty@... --check src`, `uvx pyroma@... -d .`,
  `uvx check-python-versions@... .`, optional `uv run mypy src`.
- **Tests** (`backend-pytest.yml`): `make test`.
- **Coverage** (`backend-pytest-coverage.yml`): `make test-coverage`, then
  `uv run coverage report --format markdown` into `$GITHUB_STEP_SUMMARY`.

Sources: [backend-lint.yml](https://github.com/plone/meta/blob/a4d479201c603051d05ea1db778f4515a4704a55/.github/workflows/backend-lint.yml),
[backend-pytest.yml](https://github.com/plone/meta/blob/a4d479201c603051d05ea1db778f4515a4704a55/.github/workflows/backend-pytest.yml),
[backend-pytest-coverage.yml](https://github.com/plone/meta/blob/a4d479201c603051d05ea1db778f4515a4704a55/.github/workflows/backend-pytest-coverage.yml).
The template Makefile's `test` target runs `.venv/bin/pytest`; `test-coverage` runs pytest
with `--cov` and `--cov-report term-missing`. This repository's legacy buildout coverage
gate is `--fail-under=85` (`base.cfg`), so the migrated pytest/coverage configuration
should preserve that threshold (e.g. `--cov-fail-under=85` or `[tool.coverage.report]
fail_under = 85`).

The reusable `backend-pytest.yml` has no service-container input, so PostgreSQL/MySQL jobs
must be defined in this repository's workflow (they can reuse the `setup_backend_uv`
composite action). Reusable workflow sources were checked for `services:`/inputs; none
exist in that workflow.

## 2. GitHub Actions service containers and current database images

### Service container behavior (primary GHA docs)

- Service containers are configured per job with `jobs.<job_id>.services`; GitHub starts a
  fresh container for each service and destroys it when the job completes. Only Linux
  runners support service containers; `ubuntu-latest` is suitable.
- When a job runs **directly on the runner** (not in a job container), service ports are
  not exposed by default: map them with `ports:` and connect through
  `localhost:<port>` or `127.0.0.1:<port>`. When the job runs in a container, containers
  share a bridge network and use the service label as hostname. These jobs run directly on
  the runner, so `127.0.0.1` + mapped ports is the simplest choice.
- `options:` passes Docker `create` flags, including `--health-cmd`, `--health-interval`,
  `--health-timeout`, `--health-retries` (and `--health-start-period`). The docs' PostgreSQL
  example comments that the health-check options are set "to wait until postgres has
  started"; `command:` can also pass server flags. The `--network` option is not supported.
- Do not create service containers inside a composite action; define them at job level.

Sources: [Communicating with Docker service containers](https://docs.github.com/en/actions/tutorials/use-containerized-services/use-docker-service-containers),
[Creating PostgreSQL service containers](https://docs.github.com/en/actions/tutorials/use-containerized-services/create-postgresql-service-containers),
[Workflow syntax — `jobs.<job_id>.services`](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax#jobsjob_idservices).

### PostgreSQL image versions and configuration

- PostgreSQL support policy: major versions get updates for 5 years. As of the
  [PostgreSQL versioning page](https://www.postgresql.org/support/versioning/) (checked
  2026-12-18), supported majors are **15, 16, 17, 18, 19**; PostgreSQL **14 became
  unsupported on 2026-11-12**, 13 on 2025-11-13. PostgreSQL 19.0 was released 2026-11-19.
- Official Docker image `postgres` tags from the
  [`docker-library/docs` PostgreSQL README](https://github.com/docker-library/docs/blob/d1a40b51ff5f06ce351ab95d56d768911ac0b5fb/postgres/README.md)
  (checked 2026-12-18): `19.0`/`19`, `18.7`/`18`, `17.12`/`17`, `16.16`/`16`,
  `15.20`/`15`, plus alpine variants. Pin a supported major (e.g. `postgres:18`) or exact
  patch (e.g. `postgres:18.7`) for reproducibility. `postgresql` is not used in the image
  tag (the official image is `postgres`).
- Environment variables from the official image README:
  - `POSTGRES_PASSWORD` — **required**; superuser password.
  - `POSTGRES_USER` — optional; creates that superuser and a database of the same name;
    defaults to `postgres`.
  - `POSTGRES_DB` — optional; name of the default database; defaults to `POSTGRES_USER`.
- Health check example from the GitHub docs:
  `--health-cmd pg_isready --health-interval 10s --health-timeout 5s --health-retries 5`.
  With a custom user/db, `pg_isready -U pas -d pas_test` is more explicit. The Docker host
  port map `5432:5432` lets the runner connect to `127.0.0.1:5432`.

### MySQL image versions and configuration

- MySQL has **LTS** and **Innovation** tracks. Official MySQL reference manual
  [9.7](https://dev.mysql.com/doc/refman/9.7/en/mysql-releases.html) and
  [8.4](https://dev.mysql.com/doc/refman/8.4/en/mysql-releases.html): LTS releases follow
  Oracle Lifetime Support (5 years premier + 3 years extended); Innovation releases are
  supported until the next Innovation release.
- Official Docker image `mysql` tags from the
  [`docker-library/docs` MySQL README](https://github.com/docker-library/docs/blob/d1a40b51ff5f06ce351ab95d56d768911ac0b5fb/mysql/README.md)
  (checked 2026-12-18): `26.10.0.1`/`26.10`/`latest` (`innovation`), `9.7.4.1`/`9.7`
  (`lts`), `8.4.13.1`/`8.4` (`lts`). MySQL 8.0 is in Oracle Sustaining Support as of
  2026-04-21 ([MySQL EOL announcements](https://www.mysql.com/support/eol-notice.html));
  avoid `mysql:8`/`mysql:8.0` for new CI. Prefer an LTS tag: **`mysql:8.4`** (broadest
  LTS compatibility; exact patch `mysql:8.4.13`) or `mysql:9.7` (newer LTS). Do not use
  `mysql:latest` (currently Innovation 26.10).
- Environment variables from the official image README:
  - `MYSQL_ROOT_PASSWORD` — **mandatory**.
  - `MYSQL_DATABASE` — optional database created at startup.
  - `MYSQL_USER`, `MYSQL_PASSWORD` — optional user/password; both required for a user;
    granted superuser access to `MYSQL_DATABASE`.
- The official MySQL README warns that MySQL does not accept connections until
  initialization completes and recommends connect-retry for tools that start early
  ("No connections until MySQL init completes"). Configure a health check and optionally
  a readiness retry. A practical Docker/GHA health check is:
  `mysqladmin ping -h 127.0.0.1 -u root -proot` (using TCP `127.0.0.1` avoids the Unix
  socket and the temporary initialization server), with `--health-interval=10s`,
  `--health-timeout=5s`, `--health-retries=10`, `--health-start-period=20s`. The image
  supports `--health-cmd` style Docker options; GitHub's workflow syntax docs show MySQL
  service examples as well. Map `3306:3306` for jobs running directly on the runner.

Sources: [MySQL image README](https://github.com/docker-library/docs/blob/d1a40b51ff5f06ce351ab95d56d768911ac0b5fb/mysql/README.md),
[MySQL 8.4 release model](https://dev.mysql.com/doc/refman/8.4/en/mysql-releases.html),
[MySQL 9.7 release model](https://dev.mysql.com/doc/refman/9.7/en/mysql-releases.html),
[MySQL EOL notices](https://www.mysql.com/support/eol-notice.html),
[GHA workflow syntax service options](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax#jobsjob_idservicesservice_idoptions).

## 3. Passing database URLs into `z3c.saconfig` and creating schema

### Existing test setup in this repo

`src/pas/plugins/sqlalchemy/tests/basetestcase.py` currently does:

```python
Session = named_scoped_session("pas.plugins.sqlalchemy")
...
factory = EngineFactory('sqlite:///:memory:')
engine = factory()
cls.engine = engine
Base.metadata.create_all(engine)
...
utility = GloballyScopedSession(bind=engine, twophase=TEST_TWOPHASE)
component.provideUtility(utility, provides=IScopedSession,
                         name="pas.plugins.sqlalchemy")
```

and tears down with:

```python
Session()
Base.metadata.drop_all(cls.engine)
```

`src/pas/plugins/sqlalchemy/setup_db.py` exposes the production bootstrap helper
`prepare(engine)` which is just `Base.metadata.create_all(engine)`. The plugin imports the
same named scoped session `named_scoped_session("pas.plugins.sqlalchemy")`.

### Recommended wiring

Use one environment variable (e.g. `TEST_DATABASE_URL`) read only by the test layer:

```python
import os
from z3c.saconfig import EngineFactory

DEFAULT_TEST_DATABASE_URL = "sqlite:///:memory:"

def test_database_url():
    return os.environ.get("TEST_DATABASE_URL", DEFAULT_TEST_DATABASE_URL)

# In the test layer setUp:
url = test_database_url()
engine = EngineFactory(url)()
Base.metadata.create_all(engine)  # or setup_db.prepare(engine)
# register GloballyScopedSession(bind=engine, twophase=False) as IScopedSession
# named "pas.plugins.sqlalchemy" exactly as today

# tearDown:
Session()
Base.metadata.drop_all(engine)
engine.dispose()
```

`z3c.saconfig` documentation confirms `EngineFactory(TEST_DSN)` accepts the DSN plus
normal `create_engine` arguments, returns the engine on call, and the README example
itself does `Base.metadata.create_all(engine)`. `GloballyScopedSession` accepts
`bind=engine` and skips `IEngineFactory` lookup when bound; without `bind` it looks up
`IEngineFactory` by name
([z3c.saconfig README](https://github.com/zopefoundation/z3c.saconfig/blob/f317e2fc026a12170b4f2da670389650168be745/src/z3c/saconfig/README.rst),
[utility.py](https://github.com/zopefoundation/z3c.saconfig/blob/f317e2fc026a12170b4f2da670389650168be745/src/z3c/saconfig/utility.py)).
No production ZCML change is required to test other databases: only the test layer's
engine URL changes; the service container already creates the database via its env vars.

Implementation notes:

- For PostgreSQL/MySQL, `Base.metadata.create_all(engine)` creates all tables (and
  PostgreSQL sequences) in the existing service database before tests; no CREATEDB or
  superuser privilege beyond the service user is needed for table creation in its own
  database (the official image's `MYSQL_USER` is granted all on `MYSQL_DATABASE`; default
  PostgreSQL user is superuser).
- Use `127.0.0.1` in URLs for runner-level jobs to force TCP to mapped ports and avoid
  Unix-socket behavior (`localhost` can choose a socket in some drivers).
- SQLite in-memory details from SQLAlchemy 2.0 docs: `sqlite:///:memory:` uses
  `SingletonThreadPool` by default (one connection per thread; other threads get a
  different in-memory database) and `check_same_thread=True`. For a single serialized test
  thread this is fine. If tests use multiple threads, use the shared-cache URI
  `sqlite:///file::memory:?cache=shared&uri=true` (which uses QueuePool and
  `check_same_thread=False`) or `StaticPool` with `check_same_thread=False` for
  single-connection serialized suites; `StaticPool` shares one connection/transaction and
  is explicitly documented as only appropriate for fully serialized test suites
  ([SQLite dialect docs](https://docs.sqlalchemy.org/en/20/dialects/sqlite.html#using-a-memory-database-in-multiple-threads)).
- MySQL DDL implicitly commits; do not assume `create_all`/`drop_all` can be rolled back
  inside a transaction around tests. Drop/recreate tables in the layer or clean rows per
  test (test isolation design belongs to ticket 06). PostgreSQL sequences `principals_id`
  and `role_assignment_id` are emitted by SQLAlchemy `create_all` and removed by
  `drop_all` (verified with SQLAlchemy 2.0.59 DDL compilation: sequences are created
  before tables and dropped after tables).

## 4. SQLAlchemy 2.0 dialect/driver notes and repo schema portability

### PostgreSQL

- SQLAlchemy 2.0.59 PostgreSQL dialect supports `postgresql+psycopg://` for psycopg 3
  (sync via `create_engine`; async suffix `postgresql+psycopg_async://` for async). The
  documentation notes bare `postgresql://` remains the psycopg2 dialect
  ([PostgreSQL dialect docs](https://docs.sqlalchemy.org/en/20/dialects/postgresql.html#psycopg)).
- Driver dependency: `psycopg[binary]` installs psycopg 3 plus the binary wheel (no
  external libpq build needed); current psycopg 3.3.10 requires Python >=3.10
  ([PyPI psycopg](https://pypi.org/pypi/psycopg/json)). URL example:
  `postgresql+psycopg://pas:pas@127.0.0.1:5432/pas_test`.
- Alternative: `psycopg2` with `postgresql+psycopg2://` (default for `postgresql://`),
  requiring `psycopg2-binary` or libpq; psycopg 3 is the current psycopg
  implementation per its README. Choose one and make the URL scheme match the installed
  driver.
- Schema note: the model's explicit `Sequence("principals_id")` and
  `Sequence("role_assignment_id")` compile to `CREATE SEQUENCE` on PostgreSQL (and are
  used for primary-key inserts); on SQLite/MySQL, SQLAlchemy uses the dialect's implicit
  integer primary-key autoincrement instead. This is supported cross-dialect behavior
  ([PostgreSQL sequences docs](https://docs.sqlalchemy.org/en/20/dialects/postgresql.html#sequences-serial-identity),
  [MySQL AUTO_INCREMENT docs](https://docs.sqlalchemy.org/en/20/dialects/mysql.html#auto-increment-behavior)).

### MySQL

- SQLAlchemy MySQL dialect supports both **mysqlclient** (`mysql+mysqldb://`) and
  **PyMySQL** (`mysql+pymysql://`), and docs call these the recommended MySQL dialects
  (other listed DBAPIs have caveats) ([MySQL dialect docs](https://docs.sqlalchemy.org/en/20/dialects/mysql.html)).
  Bare `mysql://` defaults to mysqlclient, so specify `mysql+pymysql://` if using PyMySQL.
- PyMySQL is pure Python and easiest for CI. Current PyMySQL 1.2.4 requires
  `PyMySQL[rsa]` to authenticate with MySQL's default `caching_sha2_password` (the extra
  pulls `cryptography`; `PyNaCl` for ed25519)
  ([PyPI PyMySQL](https://pypi.org/pypi/PyMySQL/json),
  [PyMySQL README](https://pypi.org/project/PyMySQL/)). Alternatively `mysqlclient`
  (`mysql+mysqldb://`) may require build/client libraries depending on available wheels.
- URL: `mysql+pymysql://pas:pas@127.0.0.1:3306/pas_test?charset=utf8mb4`. SQLAlchemy
  recommends `charset=utf8mb4` for Unicode/four-byte characters; modern MySQL 8+ defaults
  to utf8mb4, but explicit is portable
  ([MySQL Unicode docs](https://docs.sqlalchemy.org/en/20/dialects/mysql.html#unicode)).
- SQLAlchemy documents `pool_recycle` for MySQL's idle connection timeout (default 8h)
  ([MySQL connection timeouts docs](https://docs.sqlalchemy.org/en/20/dialects/mysql.html#connection-timeouts-and-disconnects));
  not required for short CI runs, but relevant for production session configuration.
- Schema portability observations from compiling `model.py`'s DDL against SQLAlchemy
  2.0.59 dialects:
  - `groups` is a reserved keyword in MySQL; SQLAlchemy automatically quotes it
    (`` `groups` ``) in generated DDL. ORM queries work; any raw SQL/custom model code
    must quote it on MySQL. MySQL keyword list marks `GROUPS` as reserved `(R)`
    ([MySQL keywords](https://dev.mysql.com/doc/refman/8.4/en/keywords.html)).
  - All `String` columns have lengths; `Boolean` renders `BOOL` on MySQL and `BOOLEAN` on
    PostgreSQL/SQLite; `Text` and `Float`/`DateTime` map normally.
  - `Sequence` is ignored by MySQL/SQLite as described above; `principals.id` becomes
    `AUTO_INCREMENT` on MySQL and `INTEGER PRIMARY KEY` on SQLite; child joined-table
    primary keys (`users.id`, `groups.id`) remain foreign keys without autoincrement.
  - `User.__repr__`/`Group.__repr__` return bytes in one branch due to `.encode("utf-8")`
    in current code; not a database CI concern, but note if tests assert string reprs
    across Python versions (out of scope for this ticket).
  - No change to table/column definitions appears necessary just to run on PostgreSQL or
    MySQL; let the CI jobs confirm at runtime, especially PostgreSQL `Sequence` insert
    behavior with joined-table inheritance and MySQL reserved-word quoting.

Driver/dependency recommendation for the test extra: include `psycopg[binary]` and
`PyMySQL[rsa]` (version pins decided with ticket 05), so `make install`/`uv sync --extra
test` installs both in every job; SQLite uses Python stdlib `sqlite3` and needs no extra
driver.

## 5. Triggers, matrix, and required checks

### Triggers for this repository

Repository default branch is `master`; integration branch is `python3`
(`git branch -a`). Proposed triggers:

```yaml
on:
  push:
    branches:
      - python3
  pull_request:
    branches:
      - master
  workflow_dispatch:
```

GitHub trigger reference: `push.branches` filters pushes by branch; `pull_request.branches`
filters by **target/base** branch (so a PR from `python3` or a feature branch into `master`
runs); default `pull_request` activity types are `opened`, `synchronize`, `reopened`, and
`pull_request` uses the merge ref/merge commit by default. `workflow_dispatch` allows
manual runs. If merge queue is enabled later, add `merge_group` too.
([Events that trigger workflows](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#pull_request),
[Workflow syntax](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax#onpushbranches)).

Do not add `paths` filters to the required workflow: GitHub only runs a workflow when both
branch and path filters match, and skipped/absent required checks can block merges.
([events docs branch/path behavior](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#running-your-pull_request-workflow-based-on-the-head-or-base-branch-of-a-pull-request)).

### Matrix and job layout

- `lint`: one job using `plone/meta` reusable lint workflow (Python canonical version).
- `test-sqlite`: matrix over supported Python versions (proposed 3.11–3.14 pending ticket
  05; adjust to 3.10–3.13 if Python 3.10 is retained with a compatible z3c.saconfig pin),
  default SQLite in-memory (`TEST_DATABASE_URL` unset). Use `fail-fast: false`.
- `coverage`: SQLite on canonical Python, `make test-coverage`, enforce the existing 85%
  threshold; optionally upload HTML/coverage summary artifact.
- `test-postgres`: one canonical Python version (proposed 3.12, matching Plone meta
  default), `postgres:18` service container, `TEST_DATABASE_URL=postgresql+psycopg://...`.
- `test-mysql`: one canonical Python version, `mysql:8.4` service container,
  `TEST_DATABASE_URL=mysql+pymysql://...?charset=utf8mb4`.
- `ci` gate: `if: always()`, `needs: [lint, test-sqlite, coverage, test-postgres,
  test-mysql]`, checks every `needs.<job>.result == 'success'` and exits nonzero otherwise.
  Make this single job the required status check on `master`.

If broader DB version coverage is desired later, add a non-required or required secondary
matrix (e.g. `postgres:15`/`postgres:19`, `mysql:9.7`) rather than changing the base
required image majors; PostgreSQL 15–19 and MySQL 8.4/9.7 LTS are the maintained lines found
above.

### Required checks / branch protection

GitHub protected branches and repository rulesets support "Require status checks to pass
before merging"; required status checks must be successful, skipped, or neutral before
merge, and job names should be unique across workflows. Choose either "strict" (branch
must be up to date with base) or "loose" behavior per project preference
([about protected branches](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-protected-branches/about-protected-branches),
[available ruleset rules](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/available-rules-for-rulesets)).
Require the stable `CI` gate primarily; it covers every matrix entry and DB job and avoids
renaming required checks whenever the matrix changes. The individual jobs remain visible
in the PR checks list.

## 6. Proposed concrete workflow shape

Assumptions: the packaging/test migration from tickets 05/06 has landed (so the repository
has the official-template `pyproject.toml` / `Makefile` with `make install`, `make test`,
`make test-coverage`, and test extras include `psycopg[binary]` and `PyMySQL[rsa]`). If
tests still use `bin/test` before migration, replace `make test` with the agreed command,
but keep the services/env/trigger/gate structure.

```yaml
name: CI

on:
  push:
    branches:
      - python3
  pull_request:
    branches:
      - master
  workflow_dispatch:

permissions:
  contents: read

env:
  PLONE_VERSION: "6.2.4"
  CANONICAL_PYTHON: "3.12"

jobs:
  lint:
    name: Lint
    uses: plone/meta/.github/workflows/backend-lint.yml@2.x
    with:
      python-version: "3.12"
      plone-version: "6.2.4"

  test-sqlite:
    name: Test SQLite
    strategy:
      fail-fast: false
      matrix:
        # Update with the supported Python range decided in ticket 05.
        # z3c.saconfig 2.1 requires >=3.11; adding 3.10 needs a pinned older z3c.saconfig.
        python-version: ["3.11", "3.12", "3.13", "3.14"]
    uses: plone/meta/.github/workflows/backend-pytest.yml@2.x
    with:
      python-version: ${{ matrix.python-version }}
      plone-version: "6.2.4"

  coverage:
    name: Coverage
    uses: plone/meta/.github/workflows/backend-pytest-coverage.yml@2.x
    with:
      python-version: "3.12"
      plone-version: "6.2.4"

  test-postgres:
    name: Test PostgreSQL
    runs-on: ubuntu-latest
    services:
      postgres:
        image: postgres:18   # or pin patch postgres:18.7
        env:
          POSTGRES_USER: pas
          POSTGRES_PASSWORD: pas
          POSTGRES_DB: pas_test
        ports:
          - 5432:5432
        options: >-
          --health-cmd="pg_isready -U pas -d pas_test"
          --health-interval=10s
          --health-timeout=5s
          --health-retries=5
    steps:
      - name: Checkout
        uses: actions/checkout@v7
        with:
          persist-credentials: false
      - name: Setup backend
        uses: plone/meta/.github/actions/setup_backend_uv@2.x
        with:
          python-version: "3.12"
          plone-version: "6.2.4"
      - name: Run tests
        run: make test
        env:
          TEST_DATABASE_URL: postgresql+psycopg://pas:pas@127.0.0.1:5432/pas_test

  test-mysql:
    name: Test MySQL
    runs-on: ubuntu-latest
    services:
      mysql:
        image: mysql:8.4     # or pin patch mysql:8.4.13
        env:
          MYSQL_ROOT_PASSWORD: root
          MYSQL_DATABASE: pas_test
          MYSQL_USER: pas
          MYSQL_PASSWORD: pas
        ports:
          - 3306:3306
        options: >-
          --health-cmd="mysqladmin ping -h 127.0.0.1 -u root -proot"
          --health-interval=10s
          --health-timeout=5s
          --health-retries=10
          --health-start-period=20s
    steps:
      - name: Checkout
        uses: actions/checkout@v7
        with:
          persist-credentials: false
      - name: Setup backend
        uses: plone/meta/.github/actions/setup_backend_uv@2.x
        with:
          python-version: "3.12"
          plone-version: "6.2.4"
      - name: Run tests
        run: make test
        env:
          TEST_DATABASE_URL: mysql+pymysql://pas:pas@127.0.0.1:3306/pas_test?charset=utf8mb4

  ci:
    name: CI
    if: always()
    needs:
      - lint
      - test-sqlite
      - coverage
      - test-postgres
      - test-mysql
    runs-on: ubuntu-latest
    steps:
      - name: Require all jobs to succeed
        env:
          RESULTS: >-
            ${{ needs.lint.result }} ${{ needs.test-sqlite.result }}
            ${{ needs.coverage.result }} ${{ needs.test-postgres.result }}
            ${{ needs.test-mysql.result }}
        run: |
          for result in $RESULTS; do
            if [ "$result" != "success" ]; then
              echo "Required job failed or was skipped: $RESULTS"
              exit 1
            fi
          done
```

Notes on the sample:

- `plone/meta` reusable workflows at `@2.x` are moving branch refs; for supply-chain
  pinning use an exact tag (latest is `2.14.0`) or commit SHA
  ([tags](https://github.com/plone/meta/tags)). The official template currently emits
  `@2.x`.
- `setup_backend_uv` caches uv download cache/Python and runs `make install`; the Plone
  version should be updated as 6.2 patch releases arrive (or passed from a config job
  like the official template).
- `make test` uses the pytest command agreed in ticket 06; for SQLite the default URL in
  the test layer must be `sqlite:///:memory:` when `TEST_DATABASE_URL` is unset.
- `coverage` runs SQLite by default; if the layer requires an explicit env var, set
  `TEST_DATABASE_URL: sqlite:///:memory:` on that job or default in code.
- The MySQL health command assumes a throwaway CI root password (`root`); it only needs
  to prove the server accepts TCP connections. If using `mysql:9.7`, keep the same
  service/env structure.

## Sources (all accessed 2026-12-18)

### GitHub Actions primary docs

- [Communicating with Docker service containers](https://docs.github.com/en/actions/tutorials/use-containerized-services/use-docker-service-containers)
- [Creating PostgreSQL service containers](https://docs.github.com/en/actions/tutorials/use-containerized-services/create-postgresql-service-containers)
- [Workflow syntax for GitHub Actions](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax)
- [Events that trigger workflows](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows)
- [Dependency caching](https://docs.github.com/en/actions/concepts/workflows-and-actions/dependency-caching)
- [About protected branches](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-protected-branches/about-protected-branches)
- [Available rules for rulesets](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/available-rules-for-rulesets)

### Plone templates and policies

- [`plone/cookieplone-templates` main @ `6d1b1fa`](https://github.com/plone/cookieplone-templates/tree/6d1b1fa02342c8e4f113313e39080b5423ad20f6)
  - [cookieplone-config.json (versions)](https://github.com/plone/cookieplone-templates/blob/6d1b1fa02342c8e4f113313e39080b5423ad20f6/cookieplone-config.json)
  - [backend addon cookieplone.json](https://github.com/plone/cookieplone-templates/blob/6d1b1fa02342c8e4f113313e39080b5423ad20f6/templates/add-ons/backend/cookieplone.json)
  - [generated backend addon Makefile](https://github.com/plone/cookieplone-templates/blob/6d1b1fa02342c8e4f113313e39080b5423ad20f6/templates/add-ons/backend/%7B%7B%20cookiecutter.__folder_name%20%7D%7D/Makefile)
  - [generated backend addon pyproject.toml](https://github.com/plone/cookieplone-templates/blob/6d1b1fa02342c8e4f113313e39080b5423ad20f6/templates/add-ons/backend/%7B%7B%20cookiecutter.__folder_name%20%7D%7D/pyproject.toml)
  - [generated GitHub Actions workflows](https://github.com/plone/cookieplone-templates/tree/6d1b1fa02342c8e4f113313e39080b5423ad20f6/templates/ci/gh_backend_addon/%7B%7B%20cookiecutter.__folder_name%20%7D%7D/workflows)
- [`plone/meta` `2.x` @ `a4d4792`](https://github.com/plone/meta/tree/a4d479201c603051d05ea1db778f4515a4704a55)
  - [`setup_backend_uv/action.yml`](https://github.com/plone/meta/blob/a4d479201c603051d05ea1db778f4515a4704a55/.github/actions/setup_backend_uv/action.yml)
  - [`backend-pytest.yml`](https://github.com/plone/meta/blob/a4d479201c603051d05ea1db778f4515a4704a55/.github/workflows/backend-pytest.yml)
  - [`backend-pytest-coverage.yml`](https://github.com/plone/meta/blob/a4d479201c603051d05ea1db778f4515a4704a55/.github/workflows/backend-pytest-coverage.yml)
  - [`backend-lint.yml`](https://github.com/plone/meta/blob/a4d479201c603051d05ea1db778f4515a4704a55/.github/workflows/backend-lint.yml)
- [Plone 6.2 upgrade notes (Python 3.14 support)](https://6.docs.plone.org/_sources/backend/upgrading/version-specific-migration/upgrade-to-62.md)
- [Plone 6.2.4 on PyPI](https://pypi.org/pypi/Plone/json)
- [Plone release 6.2.4 constraints](https://dist.plone.org/release/6.2.4/constraints.txt)

### Action releases

- [actions/checkout v7.0.1](https://github.com/actions/checkout/releases/tag/v7.0.1)
- [actions/setup-python v7.1.0](https://github.com/actions/setup-python/releases/tag/v7.1.0)
- [actions/cache v6.1.0](https://github.com/actions/cache/releases/tag/v6.1.0)
- [astral-sh/setup-uv v10.4.2](https://github.com/astral-sh/setup-uv/releases/tag/v10.4.2)
- [actions/upload-artifact v7.0.2](https://github.com/actions/upload-artifact/releases/tag/v7.0.2)
- [setup-uv README](https://github.com/astral-sh/setup-uv/blob/main/README.md)
- [setup-python action.yml](https://github.com/actions/setup-python/blob/main/action.yml)

### Database versions/images

- [PostgreSQL versioning policy](https://www.postgresql.org/support/versioning/)
- [Official PostgreSQL Docker README @ `d1a40b5`](https://github.com/docker-library/docs/blob/d1a40b51ff5f06ce351ab95d56d768911ac0b5fb/postgres/README.md)
- [Official MySQL Docker README @ `d1a40b5`](https://github.com/docker-library/docs/blob/d1a40b51ff5f06ce351ab95d56d768911ac0b5fb/mysql/README.md)
- [MySQL 8.4 release model](https://dev.mysql.com/doc/refman/8.4/en/mysql-releases.html)
- [MySQL 9.7 release model](https://dev.mysql.com/doc/refman/9.7/en/mysql-releases.html)
- [MySQL product support EOL announcements](https://www.mysql.com/support/eol-notice.html)
- [MySQL 8.4 keyword list](https://dev.mysql.com/doc/refman/8.4/en/keywords.html)

### z3c.saconfig and SQLAlchemy

- [z3c.saconfig PyPI metadata](https://pypi.org/pypi/z3c.saconfig/json)
- [z3c.saconfig README @ `f317e2f`](https://github.com/zopefoundation/z3c.saconfig/blob/f317e2fc026a12170b4f2da670389650168be745/src/z3c/saconfig/README.rst)
- [z3c.saconfig utility.py @ `f317e2f`](https://github.com/zopefoundation/z3c.saconfig/blob/f317e2fc026a12170b4f2da670389650168be745/src/z3c/saconfig/utility.py)
- [SQLAlchemy 2.0 PostgreSQL dialect](https://docs.sqlalchemy.org/en/20/dialects/postgresql.html)
- [SQLAlchemy 2.0 MySQL dialect](https://docs.sqlalchemy.org/en/20/dialects/mysql.html)
- [SQLAlchemy 2.0 SQLite dialect](https://docs.sqlalchemy.org/en/20/dialects/sqlite.html)
- [SQLAlchemy 2.0 connection pooling](https://docs.sqlalchemy.org/en/20/core/pooling.html)
- [psycopg PyPI metadata](https://pypi.org/pypi/psycopg/json)
- [PyMySQL PyPI metadata/README](https://pypi.org/pypi/PyMySQL/json)

### Local repository evidence

- `setup.py` (legacy Plone/buildout metadata)
- `base.cfg` (coverage `--fail-under=85`, legacy buildout parts)
- `src/pas/plugins/sqlalchemy/model.py` (tables/types/sequences)
- `src/pas/plugins/sqlalchemy/setup_db.py` (`prepare(engine)`)
- `src/pas/plugins/sqlalchemy/tests/basetestcase.py` (`SQLLayer`, in-memory SQLite,
  `EngineFactory`, `GloballyScopedSession`)
- `src/pas/plugins/sqlalchemy/plugin.py` (`named_scoped_session("pas.plugins.sqlalchemy")`)

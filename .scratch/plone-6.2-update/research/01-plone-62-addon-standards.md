# 01 — Current Plone 6.2 addon template standards

Research date: 2026-12-18. Scope: what a legacy buildout/`setup.py` Plone addon such as
`pas.plugins.sqlalchemy` (target: Plone 6.2-only, Python 3, version `1.0.0`) must migrate
to, based on primary sources.

This document separates **verified facts** (with pinned sources) from
**recommendations for this repository**.

## Source snapshot and citation key

All repository snapshots were inspected at the commits below; PyPI metadata was queried
on 2026-12-18.

- **[S1] Plone 6.2 upgrade guide** — <https://6.docs.plone.org/backend/upgrading/version-specific-migration/upgrade-to-62.html>
  (source: <https://6.docs.plone.org/_sources/backend/upgrading/version-specific-migration/upgrade-to-62.md>;
  `plone/documentation@d96326a6fee9901b7413cbe6b977f0e1a2d5d666`, branch `6.0`).
- **[S2] Plone native namespace guide** — <https://6.docs.plone.org/developer-guide/native-namespace.html>
  (source `.md` linked from the page; `plone/documentation@d96326a`).
- **[S3] Plone `plone.meta` guide** — <https://6.docs.plone.org/developer-guide/standardize-python-project-configuration.html>
  (source `.md`).
- **[S4] Plone pip install requirements + docs config** —
  <https://6.docs.plone.org/admin-guide/install-pip.html> and
  <https://raw.githubusercontent.com/plone/documentation/d96326a6fee9901b7413cbe6b977f0e1a2d5d666/docs/conf.py>
  (line 345: `SUPPORTED_PYTHON_VERSIONS_PLONE62`).
- **[S5] Cookieplone make commands reference** — <https://6.docs.plone.org/reference-guide/cookieplone-make-commands.html>.
- **[S6] Cookieplone backend_addon template docs** — <https://plone.github.io/cookieplone/reference/templates/backend_addon.html>
  (built from Cookieplone `2.0.3.dev0` docs; Cookieplone `2.0.2` on PyPI).
- **[S7] `plone/cookieplone-templates`** — <https://github.com/plone/cookieplone-templates/tree/6d1b1fa02342c8e4f113313e39080b5423ad20f6>
  (main, commit `6d1b1fa02342c8e4f113313e39080b5423ad20f6`, 2026-12-15). File citations below are relative to this
  commit: `templates/add-ons/backend/...`, `templates/ci/gh_backend_addon/...`,
  `templates/docs/starter/...`, `templates/ide/vscode/...`, `cookieplone-config.json`.
- **[S8] `plone/copier-templates` (Plone CLI 7.x copier templates)** —
  <https://github.com/plone/copier-templates/tree/5ce6b664f397cd59d06c4df4923b6de0faaf83fe>
  (main, commit `5ce6b664f397cd59d06c4df4923b6de0faaf83fe`, 2026-08-15), `backend_addon/...`.
- **[S9] `plone/plonecli`** — <https://github.com/plone/plonecli/blob/50416d6d3aca93d86616dce26112949e5f431182/README.md>
  and `pyproject.toml` on master (`50416d6d3aca93d86616dce26112949e5f431182`);
  PyPI <https://pypi.org/project/plonecli/> reports 3.0 as latest release on 2026-12-18.
- **[S10] `plone/meta`** — <https://github.com/plone/meta/tree/a4d479201c603051d05ea1db778f4515a4704a55>
  (branch `2.x`, commit `a4d479201c603051d05ea1db778f4515a4704a55`, 2026-12-15; PyPI `plone.meta` 2.14.0).
  File citations are relative to this commit: `src/plone/meta/default/*.j2`,
  `src/plone/meta/config_package.py`, `src/plone/meta/pep_420.py`, `.github/workflows/...`,
  `docs/sources/reference/...`.
- **[S11] PyPI JSON metadata** — `https://pypi.org/pypi/<name>/json` for `Plone`, `Products.CMFPlone`,
  `plone.app.testing`, `pytest-plone`, `plone.api`, `plone.restapi`, `plone.meta`, `cookieplone`,
  `plonecli`, `zest.releaser`, `towncrier`, `hatchling`, `ruff`, `mxdev` (queried 2026-12-18).
- **[S12] Plone release constraints** — <https://dist.plone.org/release/6.2-latest/constraints.txt>
  and <https://dist.plone.org/release/6-latest/constraints.txt> (queried 2026-12-18).
- **[S13] Cookieplone README** — <https://github.com/plone/cookieplone/blob/ec42faa63a3cfbabec2fff5049d3144cb80f9653/README.md>.
- **[S14] Current repo** (`pas.plugins.sqlalchemy` at `0e68a42`): `setup.py`, `base.cfg`,
  `plone-*.cfg`, `versions.cfg`, `MANIFEST.in`, `.coveragerc`, `.gitignore`, `CHANGES.rst`,
  `README.rst`, `src/pas/...`.

---

## Executive summary (recommended direction for this repo)

**Verified template baseline:** the documented official add-on scaffold is Cookieplone's
`backend_addon` template ([S6], [S7]). It generates a `pyproject.toml` project using
**hatchling + hatch-fancy-pypi-readme**, **uv + mxdev** development, **pytest + pytest-plone**
tests based on `plone.app.testing`, **ruff + zpretty + pyroma + check-python-versions** QA,
**towncrier + zest.releaser** release flow, a **Sphinx/MyST + `plone-sphinx-theme`** docs
starter, and **GitHub Actions calling reusable `plone/meta` workflows** ([S7]
`templates/add-ons/backend/{{ cookiecutter.__folder_name }}/...`, `templates/ci/gh_backend_addon/...`,
`templates/docs/starter/...`). It creates **PEP 420 native namespace** packages (no
`__init__.py` in namespace directories) and does **not** use `setup.py`, buildout, `.coveragerc`,
or `MANIFEST.in` ([S7]).

**Important discrepancies found (facts, not recommendations):**
- The Cookieplone template's Python defaults are stale relative to Plone 6.2's current
  support matrix: template emits `requires-python = ">=3.10"` and classifiers 3.10–3.13
  ([S7] `templates/add-ons/backend/.../cookieplone.json`, `pyproject.toml`), while Plone docs,
  `plone.meta`, and `Products.CMFPlone 6.2.4` metadata say Plone 6.2 supports Python
  **3.11–3.15** ([S4], [S10] `config_package.py` `TOX_TEST_MATRIX`, [S11]).
- Cookieplone's generated CI matrix still lists Plone `6.2-latest`, `6.1-latest`, `6.0-latest`
  and Python `3.10–3.13` ([S7] `templates/ci/gh_backend_addon/cookieplone.json`), which is
  broader than the 6.2-only target.
- Plone CLI stable on PyPI is still **3.0** (bobtemplates.plone + some cookieplone templates),
  while `plone/plonecli` `master` is `7.0.0b16.dev0` and uses the newer `plone/copier-templates`
  repo ([S9]). That Copier template is newer/less complete than Cookieplone's `backend_addon`
  (no CI workflows, no towncrier/release extra, no docs scaffold, stale Python/Plone defaults;
  [S8]).

**Concrete recommendation:** use Cookieplone's `backend_addon` template layout as the target
shape, but override its Python/CI defaults to the actual Plone 6.2 support window
(3.11–3.15) and keep this repo's target single-Plone-version (6.2 only). For `plone.meta`,
use its reusable GitHub Actions workflows (as Cookieplone does) and optionally its
`switch-to-pep420` / `setup-to-pyproject` migration commands; do not run `config-package`
unless you want `plone.meta`'s own setuptools + tox + black/isort/flake8 conventions to
replace the Cookieplone hatchling/ruff conventions (the two scaffolds differ; see §1.3, §3 and §6).

---

## 1. Template landscape (verified)

### 1.1 Cookieplone `backend_addon` is the documented backend add-on scaffold

- Plone docs/ Cookieplone docs list `backend_addon` as "Plone 6 Backend Add-on (Python)" and
  document `uvx cookieplone backend_addon` ([S6], [S13]).
- The template requires Cookieplone >= 2.0.0a2, `uv`, and `git`, and can generate optional
  docs, VS Code, and GitHub CI sub-templates ([S6], [S7] `cookieplone.json`).
- Verified generated tree from template docs ([S6]):
  `src/<namespace>/<pkg>/` (with no `__init__.py` in namespace dirs — test asserts this,
  [S7] `tests/templates/add-ons/backend/test_backend_cutter.py::test_native_namespace_generated`),

  `tests/conftest.py`, `tests/setup/test_setup_install.py`,
  `tests/setup/test_setup_uninstall.py`, `pyproject.toml`, `Makefile`, `README.md`,
  `CHANGELOG.md`, `CONTRIBUTORS.md`, `LICENSE.md`, `LICENSE.GPL`, `.editorconfig`, `.flake8`,
  `.gitignore`, `bobtemplate.cfg`, `mx.ini`, `instance.yaml`, `scripts/create_site.py`,
  `news/`, plus optional `docs/`, `.github/`, `.vscode/`.

### 1.2 Plone CLI current state

- `plonecli` PyPI latest release is 3.0 (queried 2026-12-18, [S11]); its README says 3.x uses
  `bobtemplates.plone` and some cookieplone templates and supports Plone >= 6.x ([S9]).
- `plonecli` master `pyproject.toml` is `7.0.0b16.dev0`; its README says "Starting from
  version 7.x, we use copier templates instead of bobtemplates.plone or cookiecutter
  templates" ([S9]). Templates live in `plone/copier-templates` ([S8]).
- The 7.x Copier `backend_addon` template generates `pyproject.toml`, `README.md`,
  `CHANGELOG.md`, `.editorconfig`, `.pre-commit-config.yaml`, `src/<pkg>/...` with
  `tests/` **inside the package** (bobtemplates layout), and uses hatchling, `version =
  "1.0.0a1"`, `requires-python = ">=3.10"`, classifiers 3.10–3.12, pytest+pytest-cov+
  pytest-plone, ruff `line-length = 100` with `target-version = "py310"`, a pre-commit config
  using ruff, and `CHANGELOG.md` `## 1.0.0a1 (unreleased)` ([S8]). It has a post-copy hook
  that renames legacy `bobtemplate.cfg`, `setup.py`, `setup.cfg` to `.bak` and migrates
  pyproject metadata/build-system to hatchling ([S8] `backend_addon/copier_hooks.py`,
  `shared/hooks/legacy_cleanup.py`).

### 1.3 `plone.meta` is the configuration standardizer, not a scaffolder

- Plone docs describe `plone.meta` for standardizing Python project configuration; it is
  mandatory for Plone GitHub org repos and encouraged for collective/private packages
  ([S3], [S10] `docs/sources/explanation/why-standardize.md`). It generates/updates
  `.editorconfig`, `.flake8`, `.gitignore`, `pyproject.toml`, `tox.ini`,
  `.pre-commit-config.yaml`, and CI workflows from templates, configured through `.meta.toml`
  ([S10] `README.md`, `docs/sources/reference/generated-files.md`).
- `plone.meta` explicitly does not scaffold new packages and does not cover monorepos/multiple
  Plone versions on one branch ([S10] `docs/sources/explanation/scope.md`).
- Its commands include `config-package`, `switch-to-pep420` (native namespace migration), and
  `setup-to-pyproject` ([S10] `pyproject.toml`, `README.md`, `docs/sources/llms.txt`).
- Its `pyproject.toml` template still uses
  `[build-system] requires = ["setuptools>=68.2,<83", "wheel"]` /
  `build-backend = "setuptools.build_meta"` ([S10] `src/plone/meta/default/pyproject.toml.j2`,
  `src/plone/meta/config_package.py` `_setuptools_upper_bound`), and its QA stack is
  pre-commit-based (pyupgrade, isort, black, zpretty, flake8, codespell, check-manifest,
  pyroma, check-python-versions, i18ndude; [S10]
  `src/plone/meta/default/pre-commit-config.yaml.j2`). That differs from Cookieplone's
  ruff + hatchling stack.

---

## 2. Repository layout and files to add/remove (verified + recommendation)

### 2.1 Verified Cookieplone backend_addon layout

- Root files (defaults, with docs + CI + VS Code enabled): `.cookieplone.json`,
  `.editorconfig`, `.flake8`, `.gitignore`, `.github/` (dependabot + workflows + agent
  instructions), `.vscode/`, `bobtemplate.cfg`, `CHANGELOG.md`, `CONTRIBUTORS.md`, `docs/`,
  `instance.yaml`, `LICENSE.GPL`, `LICENSE.md`, `Makefile`, `mx.ini`, `news/`,
  `pyproject.toml`, `README.md`, `scripts/create_site.py`, `src/`, `tests/` ([S6], [S7]).
- No `setup.py`, `setup.cfg`, `MANIFEST.in`, `.coveragerc`, buildout `.cfg` files, or
  `versions.cfg` are generated ([S6], [S7]).
- `Makefile` targets documented by Plone docs: `backend-install`, `backend-build`,
  `backend-create-site`, `backend-start`, `backend-test`, `format`, `lint`, `check`, `i18n`,
  `test`, and container/devops targets ([S5]); template Makefile adds `install`, `clean`,
  `remove-data`, `console`, `test-coverage`, `add`, `release`, `sync`, `config` ([S7]
  `templates/add-ons/backend/{{ cookiecutter.__folder_name }}/Makefile`).
- Local dev environment: `make install` uses `uvx 'mxdev[uv]' -c mx.ini` with `-e .[test]`
  from `mx.ini` and a constraints line
  `-c https://dist.plone.org/release/$(PLONE_VERSION)/constraints.txt`, creates `.venv` with
  `uv venv`, installs requirements with `uv pip install`, and generates `instance/etc/zope.ini`
  via `cookiecutter-zope-instance` (pinned in `cookieplone-config.json` `versions.cookiecutter_zope_instance: 3.1.0`)
  ([S7] Makefile, `mx.ini`, `instance.yaml`, `cookieplone-config.json`).
- `bobtemplate.cfg` is kept for `plonecli`/`bobtemplates.plone` subtemplates (`make add <template>`)
  compatibility; README says markers like `<!-- extra stuff goes here -->` are compatible with
  `plonecli`/`bobtemplates.plone` ([S7] `bobtemplate.cfg`, README).
- `src/<namespace>/` and intermediate namespace directories have **no `__init__.py`**
  (PEP 420), created by the hook with `style="native"` ([S7] hooks/post_gen_project.py,
  `tests/.../test_backend_cutter.py`).

### 2.2 Current repo inventory (verified, local `0e68a42`)

- Legacy buildout/packaging: `setup.py` (setuptools, `namespace_packages=['pas',
  'pas.plugins']`, version `0.5.dev0`, `install_requires`, `extras_require['test']`,
  `z3c.autoinclude.plugin` entry point), `base.cfg`, `plone-4.3.x.cfg`, `plone-5.0.x.cfg`,
  `plone-5.1.x.cfg`, `versions.cfg`, `MANIFEST.in`, `.coveragerc`.
- Docs/changelog: `README.rst`, `CHANGES.rst`, `.gitattributes` (`CHANGES.rst merge=union`).
- Tests currently live **inside the package** at `src/pas/plugins/sqlalchemy/tests/` and use
  legacy `Testing.ZopeTestCase`/`SQLLayer` (`tests/basetestcase.py`), with each module exposing
  `test_suite()`.

### 2.3 Recommendation for `pas.plugins.sqlalchemy`

Adopt the Cookieplone `backend_addon` layout adapted to this repo:

**Remove:**
- `setup.py`, `base.cfg`, `plone-4.3.x.cfg`, `plone-5.0.x.cfg`, `plone-5.1.x.cfg`,
  `versions.cfg`.
- `.coveragerc` (move coverage config into `pyproject.toml`; §5).
- `MANIFEST.in` (hatchling sdist/wheel configuration in `pyproject.toml`; Cookieplone template
  has no `MANIFEST.in`). If `check-manifest` is adopted via `plone.meta`, configure ignores in
  `[tool.check-manifest]` instead.
- `.gitattributes` `CHANGES.rst merge=union` only if you migrate away from `CHANGES.rst` to
  towncrier-managed `CHANGELOG.md`; otherwise keep it or rely on towncrier.
- `src/pas/__init__.py` and `src/pas/plugins/__init__.py` (native namespace migration; §4).
  Note: both currently contain only a coding comment, and `setup.py` declares them via
  `namespace_packages`; they must not remain as regular packages in a PEP 420 layout.

**Add/adapt:**
- `pyproject.toml` (metadata, build backend, deps, ruff, coverage, pytest, towncrier,
  zest-releaser; §3).
- `Makefile` (uv/mxdev dev loop, test/coverage/lint/format/release targets, optionally
  `make add` if keeping `bobtemplate.cfg`).
- `README.md` or updated `README.rst`; `CHANGELOG.md` or updated `CHANGES.rst` with towncrier
  (see §9 for RST support via `plone.meta`).
- `CONTRIBUTORS.md`, `LICENSE.md`/`LICENSE.GPL` (repo has no dedicated license file; template
  ships GPLv2 text and SPDX metadata).
- `news/` + `news/.changelog_template.jinja` (towncrier fragments; §9).
- `.editorconfig`, `.flake8` (as generated by template; note ruff is the enforced linter in
  Makefile; §6), `.gitignore` updated for uv/mxdev/ruff/pytest/coverage/docs.
- `docs/` Sphinx/MyST scaffold (optional in template; recommended here; §8).
- `.github/dependabot.yml`, `.github/workflows/{main,config,changelog}.yml` (or plone.meta
  generated workflows; §8).
- `tests/` at repo root with `tests/conftest.py`, `tests/setup/test_setup_install.py`,
  `tests/setup/test_setup_uninstall.py`, plus migrated behavioral tests; add
  `src/pas/plugins/sqlalchemy/testing.py` (`plone.app.testing` layers; §6).
- Optional local dev files from template: `mx.ini`, `instance.yaml`, `scripts/create_site.py`,
  `bobtemplate.cfg`, `.vscode/`.

---

## 3. `pyproject.toml`: build backend, metadata, dependencies, Python versions (verified + recommendation)

### 3.1 Verified Cookieplone template `pyproject.toml`

From [S7] `templates/add-ons/backend/{{ cookiecutter.__folder_name }}/pyproject.toml`:

- Metadata: `name = <python_package_name>`; `dynamic = ["version", "readme"]`;
  `license = "GPL-2.0-only"` (SPDX string); `requires-python = ">={{ __supported_versions_python[0] }}"`;
  `authors = [{name, email}]`; `keywords = ["CMS", "Plone", "Python"]`; classifiers include
  `Development Status :: 3 - Alpha`, `Framework :: Plone`, all supported Plone versions
  (`6.0`, `6.1`, `6.2`), `Framework :: Plone :: Addon`, Python versions from
  `__supported_versions_python`, `Operating System :: OS Independent`, `Environment :: Web Environment`.
- Dependencies: `Products.CMFPlone`, `plone.api`; headless adds `plone.restapi`,
  `plone.volto`; non-headless adds `z3c.jbot`.
- Optional dependencies:
  - `test`: `horse-with-no-namespace`, `plone.app.testing`, `plone.classicui` (non-headless
    and Plone >= 6.1), `plone.restapi[test]`, `pytest`, `pytest-cov`, `pytest-plone>=1.0.0a2`.
  - `release`: `zest.releaser[recommended]`, `zestreleaser.towncrier`, `zest.pocompile`.
- URLs: `Homepage`, `PyPI`, `Source`, `Tracker` under `[project.urls]`.
- Entry point:
  - For Plone 6.2 (template condition only switches to `plone.autoinclude.plugin` when
    `plone_version.startswith('6.1')`!), the generated entry point is
    `[project.entry-points."z3c.autoinclude.plugin"] target = "plone"` ([S7]).
- `[tool.uv] managed = true`.
- Build backend:
  ```toml
  [build-system]
  requires = ["hatchling", "hatch-fancy-pypi-readme"]
  build-backend = "hatchling.build"
  ```
  with `[tool.hatch.build] strict-naming = true`,
  `[tool.hatch.build.targets.sdist] exclude = ["/.github"]`,
  `[tool.hatch.build.targets.wheel] packages = ["<namespace path>/<pkg>"]`, and
  `[tool.hatch.metadata.hooks.fancy-pypi-readme]` content-type `text/markdown` concatenating
  `README.md` + separator + `CHANGELOG.md`.
- `[tool.hatch.version] path = "src/<pkg path>/__init__.py"`.
- Python version defaults: `cookieplone.json` sets `__supported_versions_python = ["3.10",
  "3.11", "3.12", "3.13"]` and `__supported_versions_plone = ["6.0", "6.1", "6.2"]`; hence
  `requires-python = ">=3.10"` and classifiers 3.10–3.13 ([S7]).
- Plone CLI 7.x Copier template differs: static `version = "1.0.0a1"`, hatchling only,
  `requires-python = ">=3.10"`, classifiers 3.10–3.12 and only the selected Plone minor,
  deps `Plone>=<minor>`, `setuptools<81` (oddly as runtime dep), optional `plone.restapi`;
  test extra `pytest`, `pytest-cov`, `pytest-plone>=0.5.0`, `plone.app.testing`,
  `plone.testing`; entry point `z3c.autoinclude.plugin`; ruff `line-length = 100`
  ([S8] `backend_addon/template/pyproject.toml.jinja`).

### 3.2 Verified Plone 6.2 Python support

- Plone 6.2 upgrade guide: "Added support for Python 3.14" ([S1]).
- Plone docs config substitution (2026-12): `SUPPORTED_PYTHON_VERSIONS_PLONE62 = "3.11, 3.12,
  3.13, 3.14 or 3.15"` ([S4] `docs/conf.py` line 345); pip install docs say "For Plone 6.2,
  Python 3.11, 3.12, 3.13, 3.14 or 3.15" ([S4]).
- PyPI metadata (2026-12-18, [S11]):
  - `Products.CMFPlone 6.2.4` (released 2026-12-15): `requires_python: >=3.11`; classifiers
    3.11, 3.12, 3.13, 3.14, 3.15. Earlier 6.2.0–6.2.3 had `>=3.10` and classifiers 3.10–3.14.
  - `Plone 6.2.4` metapackage: `requires_python: >=3.10`; classifiers 3.10–3.13.
  - `plone.api 3.0.5` (in 6.2-latest constraints, [S12]): `requires_python: >=3.11`;
    classifiers 3.11–3.15.
  - `plone.app.testing 8.0.2` (in 6.2-latest constraints): `requires_python: >=3.10`;
    classifiers 3.10–3.14.
  - `pytest-plone 1.1.1`: `requires_python: >=3.10`; classifiers 3.10–3.14, Plone 6.0/6.1/6.2.
  - `plone.restapi 10.3.1`: classifiers 3.11–3.14 (+3.8 legacy), Plone 6.2.
- `plone.meta` `TOX_TEST_MATRIX` (code, [S10] `config_package.py`) for `"6.2"` is
  `["3.15", "3.14", "3.13", "3.12", "3.11"]`. (Its docs `.meta.toml` reference still lists
  3.10–3.14; docs are stale vs code, [S10] `docs/sources/reference/meta-toml.md`.)
- `plone.meta` `switch-to-pep420` writes a news fragment saying "Support only Plone 6.2 and
  Python 3.10+" (code, [S10] `src/plone/meta/pep_420.py`), which predates the 6.2.4 >=3.11
  bump.
- Constraints file `6.2-latest` pins `Plone==6.2.4`, `plone.api==3.0.5`,
  `plone.app.testing==8.0.2`, `setuptools==84.2.1`, `horse-with-no-namespace==20260202.0`
  ([S12]).

**Factual conclusion:** current Plone 6.2 stack (docs, `Products.CMFPlone 6.2.4`,
`plone.api 3.0.5`, plone.meta test matrix) requires **Python >= 3.11**, supports 3.11–3.15.
The Cookieplone template's `>=3.10` / 3.10–3.13 defaults are out of date. The Plone
metapackage's `>=3.10` is not sufficient because pinned dependencies (`plone.api 3.0.5`)
require >=3.11.

### 3.3 Recommendation for this repo

- Target **Plone 6.2 only**: classifiers remove `Plone :: 5.1`, `5.2`, `6.0`; keep
  `Framework :: Plone`, add `Framework :: Plone :: 6.2`, `Framework :: Plone :: Addon`;
  remove `Framework :: Zope2` (use `Framework :: Zope :: 5`/omit as appropriate).
- Set `requires-python = ">=3.11"` and classifiers for Python 3.11, 3.12, 3.13, 3.14, 3.15
  to match [S4]/[S10]/[S11]; in CI at least test the minimum and maximum (3.11 and 3.15) plus
  optionally all supported versions. If supporting multiple Plone lines were desired you
  would need >=3.10 for 6.0/6.1, but map says Plone 6.2-only.
- Build backend: follow Cookieplone (`hatchling` + `hatch-fancy-pypi-readme`, dynamic version
  and readme) unless you decide to standardize on `plone.meta` `config-package`, which writes
  setuptools (`setuptools>=68.2,<83`, `wheel`). Do not mix both generators on the same
  `pyproject.toml`.
- License: use SPDX `license = "GPL-2.0-only"` (or `GPL-2.0-or-later` if that is the actual
  intent) and add `LICENSE`/`LICENSE.GPL`; current `setup.py` says `"GNU GPL v2"`.
- Keep `[project.entry-points."z3c.autoinclude.plugin"] target = "plone"` for Plone 6.2
  (matches both current repo and Cookieplone 6.2 output).
- Runtime dependencies: replace `Plone` metapackage with the explicit addon baseline
  `Products.CMFPlone` (+ `plone.api` if used; currently plugin imports `plone.base.utils` from
  CMFPlone's dependency `plone.base`), keep `SQLAlchemy`, `z3c.saconfig`, `zope.sqlalchemy`,
  `Products.PlonePAS` (>=5.0.4 per CHANGES; current setup says >=5.0.1), `DateTime` if still
  imported by `model.py`/`plugin.py`. Drop `setuptools` from runtime dependencies (it belongs
  in `[build-system]`; the old entry existed for `pkg_resources` namespace support, which
  PEP 420 removes). Run `z3c.dependencychecker` (via plone.meta tox env) if you want it to
  prove every import is declared; `[tool.dependencychecker]` mappings are generated by
  `plone.meta` ([S10] `pyproject.toml.j2`).
- Extras: define `test` with `plone.app.testing`, `pytest`, `pytest-cov`, `pytest-plone>=1.0.0a2`
  (template; currently resolves 1.1.1), plus anything needed for DB backends in ticket 04
  (e.g. PostgreSQL/MySQL drivers only in CI or optional extras); `release` with
  `zest.releaser[recommended]`, `zestreleaser.towncrier`, `zest.pocompile` per template.
  `horse-with-no-namespace` is in the template test extra for compatibility with packages
  still using `pkg_resources` namespaces ([S7], [S1] migration guidance); this addon itself
  will be native namespace, so keep it only if a dependency still requires it.
- `[tool.uv] managed = true` per template; however, the Cookieplone dev flow drives
  installation through `mxdev` + `uv pip`, not `uv sync` (`Makefile`, [S7]).

---

## 4. Native namespaces (PEP 420) — must-do for Plone 6.2

**Verified facts:**
- Plone 6.2 migrated all core packages from `pkg_resources` namespaces to native namespaces;
  `pkg_resources` was removed from `setuptools 82.0.0`; mixing namespace styles (e.g.
  `collective.example` still `pkg_resources` with core native packages) can cause
  `ModuleNotFoundError` at startup; recommendation is to migrate all namespace packages to
  native namespaces ([S1]).
- Plone native namespace guide: use `plone.meta`'s `switch-to-pep420` (which also bumps
  breaking version unless `--no-breaking`), remove `namespace_packages`, and verify test/file
  counts; build backend must have `setuptools` in `[build-system]` per that guide ([S2]).
- Cookieplone's `backend_addon` hook creates namespace packages with `style="native"` and
  tests assert no namespace `__init__.py` exists ([S7] hooks/post_gen_project.py,
  `tests/.../test_backend_cutter.py::test_native_namespace_generated`).
- `plone.meta` `switch-to-pep420` implementation (commit `a4d4792`, [S10]
  `src/plone/meta/pep_420.py`): deletes `src/<top>/__init__.py`; for direct children of
  `src/<top>/`, deletes `__init__.py` only if it contains `pkg_resources`; removes
  `namespace_packages`, `package_dir`, `find_packages`, etc. from `setup.py`; adds
  `Framework :: Plone :: 6.2`, drops Python 3.8/3.9 lines.

**Recommendation for this repo:**
- Delete `src/pas/__init__.py` and `src/pas/plugins/__init__.py` both — the second one does
  not contain `pkg_resources` (only a coding header), so `plone.meta switch-to-pep420`
  (as implemented at `a4d4792`) would **not** remove it automatically; verify both are gone.
- In the new `pyproject.toml`, omit `namespace_packages`; rely on hatchling's wheel
  `packages = ["src/pas/plugins"]` (or `src/pas`) + no `__init__.py` in namespace dirs.
- Include a `news/…breaking` entry documenting the native-namespace/Plone 6.2-only breaking
  change; ensure `src/pas/plugins/sqlalchemy/__init__.py` remains as the actual distribution
  package.

---

## 5. Test runner, `plone.app.testing` layout, coverage

### 5.1 Verified Cookieplone template

- Test runner: **pytest** with **`pytest-plone`**. `[tool.pytest.ini_options] testpaths =
  ["tests"]` ([S7] pyproject.toml).
- Test dependencies: `pytest`, `pytest-cov`, `pytest-plone>=1.0.0a2`, `plone.app.testing`,
  `horse-with-no-namespace`, `plone.restapi[test]`, conditional `plone.classicui` ([S7]).
- Package-level `src/<pkg>/testing.py` defines:
  - `class Layer(PloneSandboxLayer)` with `defaultBases = (PLONE_APP_CONTENTTYPES_FIXTURE,)`
    (`plone.app.contenttypes.testing`; note requires Plone `PLONE_APP_CONTENTTYPES_FIXTURE`);
  - `setUpZope(self, app, configurationContext)`: loads ZCML for `plone.restapi` (if headless)
    and the addon package; note comment that `z3c.autoinclude` is disabled in the base fixture;
  - `setUpPloneSite(self, portal)`: `applyProfile(portal, "<pkg>:default")`;
  - `FIXTURE = Layer()`;
  - `INTEGRATION_TESTING = IntegrationTesting(bases=(FIXTURE,), name="...")`;
  - `FUNCTIONAL_TESTING = FunctionalTesting(bases=(FIXTURE, WSGI_SERVER_FIXTURE), ...)` with
    `WSGI_SERVER_FIXTURE` from `plone.testing.zope`;
  - `ACCEPTANCE_TESTING = FunctionalTesting(bases=(FIXTURE,
    REMOTE_LIBRARY_BUNDLE_FIXTURE, WSGI_SERVER_FIXTURE), ...)` using
    `plone.app.robotframework.testing.REMOTE_LIBRARY_BUNDLE_FIXTURE`
    ([S7] `src/packagename/testing.py`).
- Top-level `tests/conftest.py`:
  ```python
  from pytest_plone import fixtures_factory
  from <pkg>.testing import ACCEPTANCE_TESTING, FUNCTIONAL_TESTING, INTEGRATION_TESTING

  pytest_plugins = ["pytest_plone"]
  globals().update(
      fixtures_factory((
          (ACCEPTANCE_TESTING, "acceptance"),
          (FUNCTIONAL_TESTING, "functional"),
          (INTEGRATION_TESTING, "integration"),
      ))
  )
  ```
  ([S7] `tests/conftest.py`).
- Example setup tests are plain pytest classes (not `unittest.TestCase`), using
  `pytest-plone` fixtures `installer`, `browser_layers`, `profile_last_version`:
  `assert installer.is_product_installed(PACKAGE_NAME) is True`,
  `assert IBrowserLayer in browser_layers`,
  `assert profile_last_version(f"{PACKAGE_NAME}:default") == "1000"`; uninstall tests use an
  autouse `uninstalled` fixture calling `installer.uninstall_product(PACKAGE_NAME)` ([S7]
  `tests/setup/test_setup_install.py`, `test_setup_uninstall.py`).
- Plone CLI 7.x Copier template also puts `testing.py` in the package and `conftest.py` +
  tests under `src/<pkg>/tests/`, using the same `pytest_plone.fixtures_factory` pattern and
  `IntegrationTesting`/`FunctionalTesting`/`AcceptanceTesting` with `WSGI_SERVER_FIXTURE`
  ([S8] `backend_addon/template/src/{{package_folder}}/testing.py.jinja`, `tests/...`).

### 5.2 Verified coverage configuration

- Cookieplone pyproject:
  ```toml
  [tool.coverage.run]
  source_pkgs = ["<package>", "tests"]
  branch = true
  parallel = true
  omit = ["src/<pkg path>/locales/*.py"]
  ```
  No `fail_under` configured ([S7] pyproject.toml).
- Makefile: `make test` runs `.venv/bin/pytest`; `make test-coverage` runs
  `.venv/bin/pytest --cov=<package> --cov-report term-missing` ([S7] Makefile).
- CI coverage job calls reusable `plone/meta` `backend-pytest-coverage.yml@2.x`, which runs
  `make test-coverage` and appends `uv run coverage report --format markdown` to the job
  summary ([S7] `templates/ci/gh_backend_addon/.../workflows/main.yml`, [S10]
  `.github/workflows/backend-pytest-coverage.yml`).
- `plone.meta` alternative (`tox -e coverage`): `coverage run --source <package> -m pytest
  ...`, `coverage report -m --format markdown`, `coverage xml`, `coverage html` ([S10]
  `src/plone/meta/default/tox-test-runner-specifics.j2`). No fail-under threshold in template.
- Current repo has `.coveragerc` including `src/pas/*`, omitting tests/upgrades, and buildout
  `test-coverage` script failing under 85% coverage. Existing tests are unittest-style
  `ZopeTestCase` with `Testing.ZopeTestCase.installProduct(...)` and `SQLLayer`
  (`tests/basetestcase.py`), and each test module defines `test_suite()`.

### 5.3 Recommendation

- Migrate test runner to **pytest + pytest-plone**; move tests to root `tests/` with
  `tests/conftest.py` registering integration/functional fixtures via `fixtures_factory`
  (Cookieplone convention; ticket 06 will lock engine/session setup/teardown). Add
  `src/pas/plugins/sqlalchemy/testing.py` following the template shape, with `Layer` based on
  an appropriate fixture (e.g. `PLONE_APP_CONTENTTYPES_FIXTURE` or a lighter
  `PloneSandboxLayer` base; `z3c.saconfig` SQLAlchemy engine/session creation belongs in layer
  setup/teardown per ticket 06). Existing profile name is `default` (registered in
  `configure.zcml` pointing to `profiles/install`), so `applyProfile(portal,
  "pas.plugins.sqlalchemy:default")` works; add `metadata.xml` with a version if using
  `profile_last_version` tests. Keep `test_recovery.py` as pure unit tests.
- Move coverage config into `[tool.coverage.run]` (no `.coveragerc`) with
  `source_pkgs = ["pas.plugins.sqlalchemy"]` (or `source`), `branch = true`,
  `omit = ["*/tests/*", "*/locales/*.py"]`; add `[tool.coverage.report] fail_under = 85` to
  preserve the existing gate if desired (template does not set one, so this is a repo
  decision). Add `pytest-cov` to `test` extra and provide `make test` / `make test-coverage`
  targets.

---

## 6. Lint / format / typecheck

### 6.1 Verified Cookieplone template

- `[tool.ruff]`:
  `target-version = "py{{ __python_version_identifier }}"` (currently `py310`),
  `line-length = 88`, `fix = true`;
  `lint.select` = `YTT, S, B, A, C4, T10, SIM, C90, E, W, F, PGH, UP, RUF`;
  `lint.ignore = ["E731"]`;
  `lint.isort` = `case-sensitive = false`, `no-sections = true`, `force-single-line = true`,
  `from-first = true`, `lines-after-imports = 2`, `lines-between-types = 1`,
  `order-by-type = false`;
  `format.preview = true`;
  `lint.per-file-ignores` `"tests/*" = ["E501", "RUF001", "S101"]`
  ([S7] `templates/add-ons/backend/.../pyproject.toml`).
- `Makefile` QA targets ([S7]):
  - `make lint`: `uvx ruff@latest check --fix --config pyproject.toml`;
    `uvx pyroma@latest -d .`; `uvx check-python-versions@latest .`;
    `uvx --python '>=3.11' --from 'zpretty>=5.0.0' zpretty --check src`.
  - `make format`: `uvx ruff@latest check --select I --fix --config pyproject.toml`;
    `uvx ruff@latest format --config pyproject.toml`;
    `uvx --python '>=3.11' --from 'zpretty>=5.0.0' zpretty -i src`.
  - `make check`: `format lint`.
- `.flake8` is still generated, with a header "Generated from:
  https://github.com/plone/meta/tree/master/config/default" (legacy path), ignores E501,
  W503, E203, E231 ([S7] `.flake8`); the Makefile does not run flake8.
- No mypy/type-check configuration or dependency in Cookieplone template ([S7]).
- Plone CLI 7.x Copier template uses ruff with `line-length = 100`,
  `target-version = "py310"`, selects `E, F, I, W, C90, B, S, UP, SIM, PGH`,
  ignores `E731`, per-file ignores `S101` in `src/**/tests/**`, plus `.pre-commit-config.yaml`
  with `ruff` + `ruff-format` and basic pre-commit-hooks (no mypy) ([S8]).
- `plone.meta` standardization uses pre-commit (`pyupgrade --py311-plus`, `isort`, `black`,
  `zpretty`, `flake8`, `codespell`, `check-manifest`, `pyroma`, `check-python-versions`,
  `i18ndude`) and `tox -e lint` / `tox -e format` via `prek` ([S10]
  `pre-commit-config.yaml.j2`, `tox-qa.j2`). Its reusable GitHub Action `backend-lint.yml`
  runs `ruff format --diff`, `ruff check --diff`, `zpretty --check`, `pyroma -d .`,
  `check-python-versions .`, and **optional** `uv run mypy src` controlled by input
  `check-typing` (default `false`) ([S10] `.github/workflows/backend-lint.yml`,
  `docs/sources/reference/shared-workflows.md`). No mypy config/dependency is generated by
  `plone.meta` either.

### 6.2 Recommendation

- Follow Cookieplone's ruff + zpretty + pyroma + check-python-versions commands and config in
  `pyproject.toml` (`Makefile` `lint`/`format`/`check`), adjusting `target-version = "py311"`
  if targeting Python 3.11+. Keep `.editorconfig`.
- Do not add mypy as a mandatory gate for the legacy codebase by default; the template does
  not include it. If desired later, enable `check-typing: true` in the reusable backend-lint
  workflow and add mypy config/deps deliberately; otherwise leave typing opt-in.
- If the project adopts `plone.meta config-package` instead of Cookieplone's Makefile QA,
  expect `plone.meta`'s black/isort/flake8/pre-commit stack and `tox -e lint/format`
  ([S10]); decide one stack in ticket 05 rather than mixing.

---

## 7. Documentation tooling/layout and dev/test docs conventions

### 7.1 Verified Cookieplone docs starter

The optional docs sub-template (`initialize_documentation` default true) generates a
Sphinx/MyST docs project ([S6], [S7] `templates/docs/starter/{{ cookiecutter.__folder_name }}/...`):

- `docs/` root with `pyproject.toml`, `Makefile`, `README.md`, `LICENSE.md`, `.gitignore`,
  `.readthedocs.yaml`, `.vale.ini`, `styles/config/vocabularies/{Base,Plone}/{accept,reject}.txt`,
  and Sphinx source under `docs/` with `conf.py`, `index.md`, `glossary.md`, `robots.txt`,
  `_static/`, `_templates/404.html`, and Diátaxis folders `concepts/`, `how-to-guides/`,
  `reference/`, `tutorials/` ([S7], generated tree in [S6]).
- Theme/extensions: `plone-sphinx-theme>=1.4.1`, `myst-parser`, `sphinx-autobuild`,
  `sphinx-copybutton`, `sphinx-design`, `sphinx-examples`, `sphinx-notfound-page`,
  `sphinx-reredirects`, `sphinx-sitemap`, `sphinx-tippy`, `sphinxcontrib-httpdomain`,
  `sphinxcontrib-httpexample`, `sphinxcontrib-mermaid`, `sphinxcontrib-video`,
  `sphinxcontrib-youtube`, `sphinxext-opengraph`, `graphviz`, `linkify-it-py`, `vale`
  declared under `[dependency-groups] dev` in the docs `pyproject.toml`
  (which itself uses setuptools as build backend and `requires-python = ">=3.10,<3.14"`,
  `version = "1.0.0"`; note this `<3.14` cap is stale relative to Plone 6.2 3.14/3.15 support)
  ([S7] docs starter `pyproject.toml`).
- `docs/conf.py`: `html_theme = "plone_sphinx_theme"`, MyST extensions/options,
  `intersphinx_mapping` including `https://6.docs.plone.org/`, linkcheck settings,
  `source_replacements` mapping `{SUPPORTED_PYTHON_VERSIONS}` (still says 3.10–3.13 in
  starter), `source_suffix = {".md": "markdown", ".rst": "restructuredtext"}`
  ([S7] `docs/conf.py`).
- `docs/Makefile`: `make html`, `livehtml`, `linkcheck`, `linkcheckbroken`, `doctest`, `vale`,
  `test` (`clean vale linkcheckbroken doctest`), `all` (`clean vale linkcheckbroken html`),
  and Read the Docs helpers (`rtd-prepare`, `rtd-pr-preview`); uses `uv sync`/`uv run`
  ([S7] docs starter `Makefile`).
- `.readthedocs.yaml`: version 2, Ubuntu 22.04, Python 3.13, cancels external PR builds when
  no docs changes (`exit 183`), runs `cd docs && make rtd-pr-preview` ([S7]).
- `.vale.ini`: `StylesPath = styles`, `MinAlertLevel = suggestion`, `Vocab = Base,Plone`,
  `Packages = Microsoft`, `BasedOnStyles = Vale, Microsoft` ([S7]).
- Generated README.md conventions: PyPI/CI badges, description, Features, Installation,
  Contribute section with prerequisites (OS, uv, Make, Git, Docker optional), installation
  (`make install`), `plonecli`/`bobtemplates.plone` `make add` usage, License, Credits;
  `make create-site`, `make start` ([S7] `templates/add-ons/backend/.../README.md`).
- Plone docs `cookieplone-make-commands` reference documents the same `make` targets for
  projects/add-ons, including `backend-test`, `format`, `lint`, `check`, `test` ([S5]).

### 7.2 Recommendation

- Add `docs/` using the Cookieplone docs starter (Sphinx + MyST + `plone-sphinx-theme`,
  Diátaxis folders, Vale, linkcheck, doctest, `.readthedocs.yaml` PR previews), and update the
  stale Python version references in docs `conf.py`/`pyproject.toml` to 3.11–3.15. README
  should carry quick install/config/dev/test instructions and link to docs; dev/test commands
  should document `make install`, `make test`, `make test-coverage`, `make lint`,
  `make format`, `make check`, `make start`/`make create-site` as per template/Makefile.
- Map says preserve/update `README.rst` and `CHANGES.rst`; either (a) migrate to
  `README.md`/`CHANGELOG.md` to match the template, or (b) keep RST and configure Sphinx/MyST
  and towncrier for RST (plone.meta supports `CHANGES.rst` towncrier settings; §9). Ticket 05
  should lock this; the docs starter itself accepts Markdown (and RST `source_suffix`).

---

## 8. GitHub Actions workflows, caching, matrix

### 8.1 Verified Cookieplone-generated workflows

From [S7] `templates/ci/gh_backend_addon/{{ cookiecutter.__folder_name }}/` (generated when
`initialize_ci` is true) and `cookieplone.json`:

- `.github/dependabot.yml`: `github-actions` ecosystem, weekly schedule.
- `.github/workflows/config.yml`: `workflow_call` reusable config with inputs
  `python-version` (default generated from `__supported_versions_python[-1]` = 3.13) and
  `plone-version` (default generated current Plone version, e.g. latest 6.2.x); computes
  `base-tag` (`sha-<short>`), `plone-version`, `path-root`; uses
  `actions/checkout@v7` and `dorny/paths-filter@v4.0.3` to filter backend/docs paths
  (`plone/cookieplone-templates/templates/ci/gh_backend_addon/.../config.yml`;
  versions pinned in `cookieplone-config.json`: `gha_version_checkout: v7`,
  `gha_version_paths_filter: v4.0.3`, `gha_version_plone_meta: 2.x`).
- `.github/workflows/main.yml`: triggers on `push` and `workflow_dispatch`; jobs:
  1. `config` calls `./.github/workflows/config.yml`.
  2. `lint` calls `plone/meta/.github/workflows/backend-lint.yml@2.x` with
     `python-version`/`plone-version` from config.
  3. `test` calls `plone/meta/.github/workflows/backend-pytest.yml@2.x` with
     `strategy.fail-fast: false`, matrix `python-version` from `__gha_python_versions`
     (`3.10–3.13`) × `plone-version` from `__gha_plone_versions` (`6.2-latest`,
     `6.1-latest`, `6.0-latest`).
  4. `coverage` calls `plone/meta/.github/workflows/backend-pytest-coverage.yml@2.x` with
     single latest python/plone from config.
  5. `report` (always) writes a job summary table of results.
  ([S7] `main.yml`, `ci/gh_backend_addon/cookieplone.json`).
- `.github/workflows/changelog.yml`: on PR types
  `assigned, opened, synchronize, reopened, labeled, unlabeled` to `main`; skips when PR has
  label `skip changelog`; calls config workflow; checks out with `fetch-depth: 0`; sets up uv
  via `plone/meta/.github/actions/setup_uv@2.x` (python version from config); fetches
  `origin/main`; runs
  `uvx towncrier check --compare-with origin/main --config pyproject.toml --dir .`; writes
  summary ([S7] `changelog.yml`).
- Caching (shared actions): `plone/meta/.github/actions/setup_backend_uv@2.x` uses
  `astral-sh/setup-uv@v10.4.2` with `cache-python: true`, `enable-cache: true`,
  `cache-dependency-glob: **/pyproject.toml, **/uv.lock`, then runs `make install` with
  `PYTHON_VERSION`/`PLONE_VERSION`; `setup_uv@2.x` uses the same action/caching ([S10]
  `.github/actions/setup_backend_uv/action.yml`, `setup_uv/action.yml`).
- Reusable `plone/meta` workflows (current `2.x`, [S10]):
  - `backend-lint.yml`: checkout@v7 with `persist-credentials: false`, setup_backend_uv@2.x,
    checks ruff format/lint, zpretty, pyroma, check-python-versions, optional mypy, summary.
  - `backend-pytest.yml`: setup_backend_uv then `make test`.
  - `backend-pytest-coverage.yml`: setup_backend_uv, `make test-coverage`, then
    `uv run coverage report --format markdown` to summary.
  - `docs-build.yml`: setup_uv, `make install`, `make linkcheckbroken`, `make build`,
    `make vale VALEOPTS="--minAlertLevel='warning'"`.
  - Callers are responsible for `permissions:`; shared workflows do not declare them ([S10]
    `docs/sources/reference/shared-workflows.md`).

### 8.2 Verified `plone.meta config-package` workflow generation

- Generates `.github/workflows/meta.yml` calling reusable jobs by default
  `qa`, `coverage`, `dependencies`, `release_ready`, `circular` via
  `plone/meta/.github/workflows/<job>.yml@2.x` with fork-PR guard; `test` moved to
  `test-matrix.yml` which runs tox matrix (only lowest and highest Python per Plone version on
  GitHub, with PyPy always included); generates `auto-update.yml` weekly (cron derived from
  repo name) and `dependabot.yml` monthly when auto-config enabled; workflows use
  checkout@v7 + `astral-sh/setup-uv@v10.4.2` with caching of pyproject/tox.ini/uv.lock or
  `**/pyproject.toml`/`**/uv.lock`, `uvx --with tox-uv tox -e ...`, constraints URL
  `https://dist.plone.org/release/<plone>-dev/constraints.txt` ([S10]
  `src/plone/meta/default/meta.yml.j2`, `test-matrix.yml.j2`, `auto-update.yml.j2`,
  `config_package.py`, `.github/workflows/{qa,coverage,dependencies,release_ready,circular}.yml`,
  `docs/sources/reference/generated-files.md`).

### 8.3 Recommendation

- Use Cookieplone's workflow set as the baseline (config/main/changelog/dependabot) calling
  `plone/meta/.github/workflows/backend-*.yml@2.x`; this is the template's own pattern. For a
  Plone 6.2-only addon, reduce the test matrix to `plone-version: ["6.2-latest"]` and Python
  3.11–3.15 (or 3.11 & 3.15 to keep CI lean, with all versions optional); update the
  generated config defaults if you keep `config.yml`.
- Keep the `changelog.yml` towncrier PR check; add `skip changelog` label support as in the
  template.
- Database service jobs (PostgreSQL/MySQL) are **not** part of the standard addon template;
  they are governed by ticket 04, but should plug into the same `make test`/`make
  test-coverage` contract and GHA service containers/caching. Ensure `permissions:` is
  declared at workflow/job level if calling plone.meta reusable workflows ([S10]).
- Pin action versions as Cookieplone does (`actions/checkout@v7`,
  `dorny/paths-filter@v4.0.3`, `plone/meta/...@2.x`); `setup_backend_uv` already handles uv
  caching.

---

## 9. Release/versioning and the `1.0.0` metadata/changelog (verified + recommendation)

### 9.1 Verified Cookieplone conventions

- Version source: `src/<pkg>/__init__.py` defines `__version__ = "{{ cookieplone.__version_package }}"`
  with template default `__version_package = "1.0.0a0"`; `pyproject.toml` uses dynamic version
  via `[tool.hatch.version] path = "src/<pkg path>/__init__.py"` ([S7] `cookieplone.json`,
  `src/packagename/__init__.py`, `pyproject.toml`).
- Changelog: `CHANGELOG.md` starts with a "do not edit directly, create a file in `news`"
  comment linking to `plone.releaser/ADD-A-NEWS-ITEM.rst`, followed by
  `<!-- towncrier release notes start -->` ([S7] `CHANGELOG.md`).
- `news/` contains `.gitkeep` and `.changelog_template.jinja`; `[tool.towncrier]` config in
  `pyproject.toml`: `directory = "news/"`, `filename = "CHANGELOG.md"`,
  `start_string = "<!-- towncrier release notes start -->\n"`,
  `title_format = "## {version} ({project_date})"`,
  `template = "news/.changelog_template.jinja"`, `issue_format` = GitHub issue link,
  `underlines = ["", "", ""]`; types `breaking`, `feature`, `bugfix`, `internal`,
  `documentation`, `tests` ([S7] pyproject.toml, `news/.changelog_template.jinja`).
- Release tooling: optional `release` extra (`zest.releaser[recommended]`,
  `zestreleaser.towncrier`, `zest.pocompile`); `[tool.zest-releaser]
  python-file-with-version = "src/<pkg path>/__init__.py"`; `make release` installs
  `.[release]` and runs `uv run fullrelease` ([S7] pyproject.toml, Makefile).
- PR changelog check via `towncrier check --compare-with origin/main` ([S7]
  `workflows/changelog.yml`).
- Plone CLI 7.x Copier template uses static `version = "1.0.0a1"` in pyproject and
  `CHANGELOG.md` `## 1.0.0a1 (unreleased)`; no towncrier/release extra in its template
  ([S8]).
- `plone.meta` supports both Markdown (`CHANGES.md`) and RST (`CHANGES.rst`) towncrier
  configs: `pyproject.toml.j2` detects `CHANGES.md` vs `CHANGES.rst` and for RST uses
  `filename = "CHANGES.rst"`, `title_format = "{version} ({project_date})"`,
  `underlines = ["-", ""]` (types `breaking`, `feature`, `bugfix`, `internal`,
  `documentation`, `tests`) ([S10] `pyproject.toml.j2`, `config_package.py`). Its
  `release-check` tox env runs `towncrier build --version=100.0.0 --yes`,
  `python -m build --sdist`, `twine check dist/*` ([S10]
  `src/plone/meta/default/tox-plone-depending-qa.j2`).
- Current repo `setup.py` version is `0.5.dev0`; `CHANGES.rst` top section is `0.5
  (unreleased)`; `.gitattributes` sets `CHANGES.rst merge=union` (local).

### 9.2 Recommendation for this repo's `1.0.0` release

- Use **1.0.0** as the target final version (breaking release for Plone 6.2-only, native
  namespace, password hashing change; map target). Practical flow:
  1. Set `__version__ = "1.0.0"` in `src/pas/plugins/sqlalchemy/__init__.py` (or start with
     `1.0.0a0`/`1.0.0a1` prerelease to mirror template default `1.0.0a0`, then release
     `1.0.0` via zest.releaser).
  2. Add towncrier `news/` entries including a `breaking` fragment covering: drop
     Plone 4.3/5.x/6.0 and Python <3.11, PEP 420 native namespace, password hash storage
     change (cross-reference tickets 03/07), plus feature/bugfix/internal entries.
  3. Configure `[tool.towncrier]` + `[tool.zest-releaser]` in `pyproject.toml` and add
     `release` optional dependencies as in the template; use `zest.releaser` `fullrelease`
     (or `make release`) to build/sign/tag/publish.
  4. Set `Development Status :: 5 - Production/Stable` (or `4 - Beta` if preferred; template
     default is `3 - Alpha`) and classifiers `Framework :: Plone :: 6.2` +
     `Framework :: Plone :: Addon`; don't keep `0.5`/old Plone classifiers.
  5. Changelog format: template convention is `CHANGELOG.md` + towncrier. If ticket 05 keeps
     `CHANGES.rst` per map, use `plone.meta`'s RST towncrier settings (filename
     `CHANGES.rst`, `title_format = "{version} ({project_date})"`, underlines `["-", ""]`) and
     set `readme = "README.rst"` in `pyproject.toml` (skip fancy-pypi-readme or use the RST
     readme directly); otherwise convert README/CHANGELOG to Markdown to match Cookieplone and
     hatch-fancy-pypi-readme.
- Include a GitHub release/changelog check in CI (`changelog.yml` + `towncrier check`) as in
  the template.

---

## 10. Concrete migration checklist (summary of recommendations)

1. **Packaging/files**: remove `setup.py`, buildout cfg files, `versions.cfg`,
   `.coveragerc`, `MANIFEST.in`; add `pyproject.toml`, `Makefile`, `news/`, docs, `.github/`,
   `.editorconfig`, `CONTRIBUTORS.md`, license files, updated `.gitignore`; move tests to
   root `tests/`. (Keep `bobtemplate.cfg`/`mx.ini`/`instance.yaml`/`scripts/create_site.py`
   if you want Cookieplone local-dev and `plonecli add` workflows.)
2. **Namespace**: delete `src/pas/__init__.py` and `src/pas/plugins/__init__.py`; remove
   `namespace_packages`; rely on PEP 420; verify hatch wheel contents include
   `src/pas/plugins/sqlalchemy/...`.
3. **Metadata/build**: hatchling + hatch-fancy-pypi-readme (or plone.meta setuptools
   alternative, not both); `license = "GPL-2.0-only"`; `requires-python = ">=3.11"`;
   classifiers Plone 6.2/Addon + Python 3.11–3.15; dynamic version path in package
   `__init__.py`; keep `z3c.autoinclude.plugin` entry point; `[tool.uv] managed = true`.
4. **Dependencies**: explicit runtime deps (`Products.CMFPlone`, `plone.api` if used,
   `Products.PlonePAS`, `DateTime`, `SQLAlchemy`, `z3c.saconfig`, `zope.sqlalchemy`; drop
   `setuptools`, reconsider `Plone` metapackage); `test` extra (`plone.app.testing`, `pytest`,
   `pytest-cov`, `pytest-plone>=1.0.0a2`, plus DB drivers per ticket 04); `release` extra
   (`zest.releaser[recommended]`, `zestreleaser.towncrier`, `zest.pocompile`).
5. **Tests/coverage**: pytest + pytest-plone; `testing.py` with
   `PloneSandboxLayer`/`IntegrationTesting`/`FunctionalTesting`/`AcceptanceTesting`
   (`WSGI_SERVER_FIXTURE`); root `tests/conftest.py` with `fixtures_factory`; move coverage
   config to `pyproject.toml` (`branch = true`; optionally `fail_under = 85`); Makefile
   `test`/`test-coverage`.
6. **QA**: ruff (`line-length = 88`, template rule set), zpretty, pyroma,
   check-python-versions via Makefile `lint`/`format`/`check`; no mandatory mypy by default
   (optional `check-typing` in plone/meta backend-lint).
7. **Docs**: Sphinx + MyST + `plone-sphinx-theme` under `docs/` with Diátaxis layout, Vale,
   linkcheck/doctest, Read the Docs config, Makefile targets; update Python version
   references to 3.11–3.15; document dev/test/CI commands in README/docs.
8. **CI**: `.github/workflows/{config,main,changelog}.yml` + `dependabot.yml` following
   Cookieplone, calling `plone/meta/.github/workflows/backend-{lint,pytest,pytest-coverage}.yml@2.x`
   with uv caching via `setup_backend_uv`; matrix 6.2-only (`6.2-latest`) and Python
   3.11–3.15 (or min/max); towncrier PR check; add DB service jobs per ticket 04.
9. **Release**: version `1.0.0` in `src/pas/plugins/sqlalchemy/__init__.py`; towncrier
   `news/` with breaking entries; zest.releaser/fullrelease `make release`; changelog
   Markdown (template) or RST via plone.meta settings; remove old `0.5.dev0` metadata and
   update classifiers.

---

## Open conflicts to resolve in ticket 05 (decisions, not facts)

1. **Cookieplone Markdown vs repo RST**: template uses `README.md`/`CHANGELOG.md` +
   hatch-fancy-pypi-readme; map says update `README.rst`/`CHANGES.rst`. Keeping RST is
   supported by towncrier config from `plone.meta`, but requires adapting readme metadata.
2. **Hatchling vs setuptools**: Cookieplone/Plone CLI 7.x use hatchling; `plone.meta`
   `config-package` generates setuptools. Pick one standardization path (recommendation:
   Cookieplone hatchling + shared `plone/meta` workflows, since ticket asks for current addon
   template conventions).
3. **Python lower bound**: Cookieplone template still defaults `>=3.10`/3.10–3.13, while
   Plone 6.2.4 / docs / plone.meta say 3.11–3.15. Recommend 3.11 minimum.
4. **Tests location**: Cookieplone `backend_addon` puts `tests/` at repo root; Plone CLI 7.x
   Copier template keeps `src/<pkg>/tests/`. Recommend Cookieplone root `tests/` layout.
5. **Coverage threshold**: template has no fail-under; current repo gates at 85%. Recommend
   preserving `fail_under = 85` if parity is desired.

# 02 — Plone 6.2 / Python 3 API compatibility audit and z3c.saconfig integration

**Ticket:** `.scratch/plone-6.2-update/issues/02-plone-62-api-compatibility-audit.md`
**Branch:** `research/02-plone-62-api-audit`
**Audit date:** 2026-12-18
**Scope:** `src/pas/plugins/sqlalchemy/`, `setup.py`, buildout files, package namespace/data configuration
**Target stack audited:** Plone 6.2.4 / Products.CMFPlone 6.2.4, Python 3.11+ (3.11–3.14/3.15), Zope 6.4, AccessControl 7.9, Products.PlonePAS 9.0.0, Products.PluggableAuthService 4.4, Products.GenericSetup 5.2, plone.base 4.0.3, plone.autoinclude 3.0.1, SQLAlchemy 2.0.59 and 2.1.10, z3c.saconfig 2.1, zope.sqlalchemy 4.2.

---

## Executive summary

The addon is **functionally close to working on Plone 6.2**: its existing test suite passes against the current Plone/PAS/Zope packages on Python 3.12 with both SQLAlchemy 2.0.59 and 2.1.10 (52/52 tests), and `z3c.saconfig` 2.1 works with SQLAlchemy 2.0/2.1 and the addon's named session **without a patch or wrapper**.

However, there are **four hard blockers** and several compatibility/security/interface risks:

1. **Packaging is broken under Plone 6.2's pinned setuptools 84.2.1** because `setup.py` still declares `namespace_packages=['pas', 'pas.plugins']` while `src/pas/__init__.py` and `src/pas/plugins/__init__.py` are empty (no `declare_namespace()`). `pip wheel` fails at `egg_info` with `Namespace package problem: pas is a namespace package...`. Convert to PEP 420 native namespaces per the Plone 6.2 migration guide.
2. **`z3c.saconfig` / `zope.sqlalchemy` are unpinned.** The latest maintained releases required for Plone 6.2 are `z3c.saconfig>=2.0` (2.1 current, requires Python >=3.11) and `zope.sqlalchemy>=4.0` (4.2 current; 4.0 migrated to native namespaces and 4.2 supports SQLAlchemy 2.1). Older releases use `pkg_resources` namespaces and conflict with Plone 6.2's native namespaces; `z3c.saconfig`'s own metadata only requires `zope.sqlalchemy>=0.5`, so the addon must constrain it.
3. **`plugin.py`'s `graceful_recovery` decorator drops `__name__`**, causing AccessControl security declarations to be attached to a fictitious `wrapper` method rather than each plugin method. Importing the plugin logs `Conflicting security declarations for 'wrapper'` and `Class "Plugin" had conflicting security declarations`, and the intended private/protected declarations are not applied to the real methods. Add `functools.wraps(func)` in the wrapper (and/or update decorator order) to restore correct security metadata.
4. **`_enumerate()` uses `cls[sort_by]`**, which raises `TypeError: <class 'sqlalchemy.orm.decl_api.DeclarativeMeta'> is not a generic class` on both SQLAlchemy 2.0.59 and 2.1.10 whenever `sort_by` is used. It should use `getattr(cls, propmap[sort_by])`. Existing tests do not pass `sort_by`, so this regression is currently uncovered.

Additional Python 3 / interface issues: two model `__repr__` methods return `bytes` (TypeError under Python 3); the plugin is missing `IUserEnumerationPlugin.updateUser`, `IMutablePropertiesPlugin.deleteUser`, and `IGroupManagement.setRolesForGroup`; the profile uses the deprecated `Products.CMFPlone.interfaces.IPloneSiteRoot` alias; the README's `collective.saconnect` alternative is Python-2-only at its latest release (2.0.1) and unusable on Plone 6.2; and the README claim that tables are created automatically on profile installation is wrong (only `setup_db.prepare` called via `z3c.saconfig` engine `setup=` creates them).

---

## 1. Target versions and Python support

Verified from primary package metadata/changelogs:

- **Plone 6.2.4 / Products.CMFPlone 6.2.4**:
  - `Products.CMFPlone 6.2.4` metadata: `Requires-Python: >=3.11`, classifiers Python 3.11, 3.12, 3.13, 3.14, 3.15 [S1].
  - Plone 6.2 upgrade guide: “Plone 6.2 supports Python 3.14” and documents the move of all core packages to PEP 420 native namespaces, noting `pkg_resources` was removed from setuptools 82.0.0 [S2][S3].
  - Current Plone 6.2 buildout constraints pin `Plone = 6.2.4`, `Products.PlonePAS = 9.0.0`, `Products.PluggableAuthService = 4.4`, `Products.GenericSetup = 5.2`, `AccessControl = 7.9`, `plone.base = 4.0.3`, `plone.autoinclude = 3.0.1`, `plone.protect = 6.0.2`, `setuptools = 84.2.1`, `horse-with-no-namespace = 20260202.0` [S4].
- **z3c.saconfig 2.1** (latest on PyPI as of audit): `Requires-Python: >=3.11`; classifiers 3.11–3.14; `Requires-Dist: zope.sqlalchemy>=0.5` plus zope.* packages [S5]. Changelog: 2.0 replaced `pkg_resources` namespace with PEP 420 native namespace (2025-06-24); 2.1 dropped Python 3.9/3.10 and added 3.14 (2026-10-06); 1.0 updated tests for SQLAlchemy 2 and ignores `convert_unicode` in ZCML [S5].
- **zope.sqlalchemy 4.2** (latest on PyPI): `Requires-Python: >=3.11`; `Requires-Dist: SQLAlchemy!=2.0.32,!=2.0.33,!=2.0.34,!=2.0.35,>=1.4.7`, `transaction>=1.6.0`, `zope.interface>=3.6.0` [S6]. Changelog: 4.0 moved to PEP 420 native namespace and excludes SQLAlchemy 2.0.32–2.0.35 (deadlock issue #84); 4.2 adds SQLAlchemy 2.1 and Python 3.15 support [S6].
- **SQLAlchemy latest:** 2.1.10 was latest at audit; 2.0 line latest is 2.0.59 (PyPI JSON). `zope.sqlalchemy 4.2` explicitly supports SQLAlchemy 2.1 [S6][S7].

**Python version finding:** current `setup.py` has no `python_requires` and classifiers claim Python 3.8–3.12; that contradicts Plone 6.2 (`>=3.11`) and z3c.saconfig 2.1/zope.sqlalchemy 4.2 (`>=3.11`). Set `python_requires=">=3.11"` and update classifiers to at least 3.11–3.14 (note z3c.saconfig 2.1 classifiers stop at 3.14 while CMFPlone 6.2.4 advertises 3.15; Python 3.15 is unverified for z3c.saconfig 2.1).

---

## 2. z3c.saconfig + SQLAlchemy 2.0/2.1 on Plone 6.2

### Verdict

**Yes, `z3c.saconfig` 2.1 works on Plone 6.2 + Python 3.11+ + SQLAlchemy 2.0/2.1 with the current PluggableAuthService stack, without patching or a wrapper, provided the supported minimum versions are declared.** The addon's exact named-session integration was reproduced successfully.

### Verified mechanics (primary source inspection)

From `z3c.saconfig==2.1` wheel source [S5]:

- `z3c.saconfig/__init__.py` exports `Session`, `named_scoped_session`, `EngineFactory`, `GloballyScopedSession`, `SiteScopedSession`.
- `z3c/saconfig/scopedsession.py`:
  - `named_scoped_session(name)` caches and returns a `sqlalchemy.orm.scoped_session` whose `session_factory` and `scopeFunc` resolve `IScopedSession` named `name` lazily via `component.getUtility(IScopedSession, name)`.
  - Therefore `Session = named_scoped_session("pas.plugins.sqlalchemy")` is safe at module import time; a missing utility only fails on `Session()` (which the addon's `graceful_recovery` catches as `ComponentLookupError` and returns a default — an intentional existing behavior documented in AGENTS.md).
- `z3c/saconfig/utility.py`:
  - `GloballyScopedSession(engine='', **kw)` stores `SESSION_DEFAULTS = {'autocommit': False, 'autoflush': True}` merged with `kw`.
  - `sessionFactory()` resolves `IEngineFactory` by `engine` name unless `bind` is passed, calls `sqlalchemy.orm.create_session(**kw)`, and calls `zope.sqlalchemy.register(session)` for transaction integration.
  - `autocommit=False` is still accepted by SQLAlchemy 2.0.59 and 2.1.10 `Session` (SQLAlchemy 2.1 signature still exposes `autocommit: Literal[False] = False` as a legacy no-op); no incompatibility in this path.
  - `EngineFactory` uses `sqlalchemy.create_engine(*args, **kw)` and fires `IEngineCreatedEvent`.
- `z3c/saconfig/zcml.py` + `meta.zcml`:
  - Provides `<engine>` and `<session>` directives in namespace `http://namespaces.zope.org/db` via `<include package="z3c.saconfig" file="meta.zcml"/>`.
  - `<engine setup="pas.plugins.sqlalchemy.setup_db.prepare" ...>` resolves the callback and schedules it with the engine instance returned by `factory()`; in ZCML the engine is created eagerly when the directive executes.
  - `<session name="pas.plugins.sqlalchemy" engine="pas"/>` registers a `GloballyScopedSession` utility under that exact name.
  - `convert_unicode` in `<engine>` is ignored with a `DeprecationWarning` in 2.1 (removed in SQLAlchemy 2).
- `zope.sqlalchemy 4.2`:
  - `datamanager.py` registers event listeners (`after_begin`, `after_attach`, `after_flush`, `after_bulk_update`, `after_bulk_delete`, `before_commit`, `do_orm_execute`) and joins sessions to Zope `transaction` via `IDataManager`.
  - No deprecated SQLAlchemy 1.x APIs were found in the tested paths; `z3c.saconfig` 2.1's own doctest suite passed under SQLAlchemy 2.1.10 [S8].

### Exact integration required for named scoped session `pas.plugins.sqlalchemy`

The session name is **hard-coded** in `plugin.py:42` and `tests/basetestcase.py:18`; changing it breaks the addon.

ZCML form (recommended; matches README, fixing the typo in the README's `url="url=..."` line):

```xml
<configure xmlns="http://namespaces.zope.org/db">
  <include package="z3c.saconfig" file="meta.zcml"/>

  <engine name="pas" url="postgresql://localhost/pas"
          setup="pas.plugins.sqlalchemy.setup_db.prepare" />
  <session name="pas.plugins.sqlalchemy" engine="pas" />
</configure>
```

Programmatic/test form (as used by `tests/basetestcase.py`):

```python
engine = EngineFactory("sqlite:///:memory:")()
Base.metadata.create_all(engine)
utility = GloballyScopedSession(bind=engine, twophase=False)
component.provideUtility(utility, provides=IScopedSession,
                         name="pas.plugins.sqlalchemy")
```

`setup_db.prepare(engine)` is just `Base.metadata.create_all(engine)` and creates tables `principals`, `users`, `groups`, `role_assignments`, `group_members` [S9].

### Runtime verification performed

In an isolated Python 3.12 venv with the exact Plone 6.2-pinned versions of relevant packages (Zope 6.4, AccessControl 7.9, Products.PlonePAS 9.0.0, Products.PluggableAuthService 4.4, Products.GenericSetup 5.2, Products.CMFCore 3.9, plone.base 4.0.3) plus `z3c.saconfig 2.1`, `zope.sqlalchemy 4.2`, `transaction`, `SQLAlchemy 2.1.10` and separately `SQLAlchemy 2.0.59`:

- `z3c.saconfig` doctest suite: **passes with SQLAlchemy 2.1.10**; with SQLAlchemy 2.0.59 one doctest expectation differs only in URL rendering (`Engine(sqlite:///%3Amemory%3A)` vs `Engine(sqlite:///:memory:)`) — not a runtime failure [S8].
- Addon test suite via `python -m zope.testrunner --test-path=src -s pas.plugins.sqlalchemy`: **52 tests pass** with both SQLAlchemy 2.1.10 and 2.0.59 (Python 3.12.3).
- Custom named-session script using only ZCML:
  - registered `<engine name="pas" ... setup="pas.plugins.sqlalchemy.setup_db.prepare"/>`
  - registered `<session name="pas.plugins.sqlalchemy" engine="pas"/>`
  - `named_scoped_session("pas.plugins.sqlalchemy")` resolved the `GloballyScopedSession`, bound to the engine, created all 5 tables via the setup callback, persisted a `User` across `transaction.commit()`, and loaded/verified the password in a new session [S8].

### Integration risks / constraints

- **Minimum versions required for Plone 6.2:** require `z3c.saconfig>=2.0` (prefer `>=2.1` with Python >=3.11) and `zope.sqlalchemy>=4.0` (prefer `>=4.2` for SQLAlchemy 2.1 / Python 3.12+ era). `z3c.saconfig`'s metadata only says `zope.sqlalchemy>=0.5`; without an explicit pin, a resolver constrained by an old project could select pre-4.0 `pkg_resources`-namespace `zope.sqlalchemy` or pre-2.0 `z3c.saconfig`, conflicting with Plone 6.2's native namespaces [S2][S3][S5][S6].
- **SQLAlchemy 2.0.32–2.0.35 must be avoided**; `zope.sqlalchemy 4.2` already declares `!=2.0.32..!=2.0.35`, but the addon's own unpinned `SQLAlchemy` does not. Prefer `SQLAlchemy>=2.0` (verified 2.0.59 and 2.1.10) or leave it constrained by `zope.sqlalchemy>=4.2` and add a direct lower bound.
- **`setup_db.prepare` is not called by the GenericSetup install step.** `setuphandlers.install()` only installs/activates the PAS plugin. Tables exist only if:
  - the engine ZCML directive includes `setup="pas.plugins.sqlalchemy.setup_db.prepare"`, or
  - application code/programmatic setup calls `setup_db.prepare(engine)` / `Base.metadata.create_all(engine)`.
  The README statement “tables will be created automatically on installation” is inaccurate. Note also that ZCML `setup=` causes the callback (and eager engine creation) at Zope startup via `z3c.saconfig`'s action; if a database is unreachable at startup, startup will fail [S5].
- **Collective.saconnect is not a viable Plone 6.2 alternative at its latest release.** `collective.saconnect 2.0.1` source is Python 2-only and incompatible with Plone 6.2/Python 3.11+: `storage.py` imports `interfaces` and `UserDict.DictMixin`; `browser/panel.py` uses Python 2 tuple parameter unpacking (`def remove(self, (id, item)):`); `genericsetup.py` encodes names/values to bytes (`encode('ascii')`) while storage requires `str`; `setup.py` declares `namespace_packages=['collective']` using `pkg_resources`. Do not document it as the Plone 6.2 control-panel path unless it is replaced/ported [S10].
- **`Plone` meta-package / `Products.PlonePAS` lower bounds:** current `setup.py` has `Products.PlonePAS>=5.0.1` and unpinned `Plone`. For the Plone 6.2 matrix, use at least `Products.PlonePAS>=9.0.0` (Plone 6.2 pin) and declare direct imports (`Products.PluggableAuthService>=4.4`, `plone.base>=4.0.3` if the `plone.base.utils` import remains, etc.), or keep `Plone` but align minimums.

---

## 3. Source and configuration audit

### 3.1 `src/pas/plugins/sqlalchemy/plugin.py`

| Item | Finding | Minimal change |
|---|---|---|
| Imports / APIs | `AccessControl.ClassSecurityInfo`, `AccessControl.SecurityManagement.getSecurityManager`, `AccessControl.class_init.InitializeClass`, `AccessControl.Permissions.add_user_folders`, `Acquisition.aq_get`, `DateTime.DateTime`, `OFS.Cache.Cacheable`, `Products.PageTemplates.PageTemplateFile.PageTemplateFile`, `Products.CMFCore.utils.getToolByName`, `plone.base.utils.safe_text/safe_bytes`, `zope.interface.interfaces.ComponentLookupError`, `zope.dottedname.resolve.resolve`, `zope.event.notify`, `zope.interface.implementer` all exist in the audited Plone 6.2 stack (AccessControl 7.9, Zope 6.4, Products.CMFCore 3.9, plone.base 4.0.3, zope.interface 8.7) [S11][S12][S13][S14]. | None required for these imports. `safe_text`/`safe_bytes` are valid in plone.base 4.0.3 (only `safeToInt` is deprecated), but `safeencode`/`safedecode` are unused dead code and can be removed to drop a direct `plone.base` import. |
| `graceful_recovery` decorator (lines 88–142) | Returns `wrapper` without `functools.wraps(func)`. Because `@security.private` / `@security.protected(...)` are applied outside `@graceful_recovery`, AccessControl `SecurityInfo.private/public/protected` reads `func.__name__` = `"wrapper"` for every decorated method. Importing the package logs 6× `Conflicting security declarations for 'wrapper'` and `Class "Plugin" had conflicting security declarations`. The security declarations are registered for non-existent method name `wrapper`, not for `doChangeUser`, `doDeleteUser`, `authenticateCredentials`, `enumerateUsers`, `getRolesForPrincipal`, `getPropertiesForUser`, `getGroupsForPrincipal`, `enumerateGroups`, `addGroup`, `addPrincipalToGroup`, `removeGroup`, `removePrincipalFromGroup`, `allowDeletePrincipal`, `allowGroupAdd`, `allowGroupRemove`, `getGroupById`, `getGroups`, `getGroupIds`, `getGroupMembers`, `setPropertiesForUser`, etc. This is a real security/protection bug in Python 3/Plone 6.2 and is visible at import [S11]. | Add `import functools` and decorate `wrapper` with `@functools.wraps(func)` inside `graceful_recovery` so AccessControl sees the real method name/docstring. Verify no warnings at import and that intended `private`/`protected` restrictions are applied to actual method names. |
| `_enumerate()` clause helper (lines 350–361) | `return column == v` references undefined `v`; dead/unreachable branch after `if exact_match or not isinstance(value, str): ... elif isinstance(value, str): ...`. Not triggered by current tests, but a latent `NameError`. | Remove the unreachable branch / return `column == value`. |
| `_enumerate()` sorting (lines 375–376) | `if sort_by is not None and sort_by in propmap: query = query.order_by(getattr(cls[sort_by]))`. `cls[sort_by]` raises `TypeError: DeclarativeMeta is not a generic class` on SQLAlchemy 2.0.59 and 2.1.10 (verified). It also uses `sort_by` instead of mapped column name. | Change to `query.order_by(getattr(cls, propmap[sort_by]))` (or `getattr(cls, sort_by)` after validating). Add a test calling `enumerateUsers(sort_by='id')`/`enumerateGroups(sort_by='id')`. |
| `_enumerate()` unknown criteria (line 367–368) | `column = getattr(cls, propmap[term])` raises `KeyError` for unknown criteria; PAS `IUserEnumerationPlugin`/`IGroupEnumerationPlugin` docstrings require plugins to ignore unknown criteria [S15]. | Skip terms not in `propmap` (`if term not in propmap: continue`). |
| Interface completeness | `Plugin` implements interfaces whose current definitions require methods it lacks (verified with PlonePAS 9.0.0 / PAS 4.4): `IUserEnumerationPlugin.updateUser(user_id, login_name)` [S15], `IMutablePropertiesPlugin.deleteUser(user_id)` [S16], `IGroupManagement.setRolesForGroup(group_id, roles=())` [S17]. `IUserManagement` also inherits `IUserAdderPlugin.doAddUser`; present. PAS `_updateLoginName` explicitly does `if not hasattr(updater, 'updateUser'): logger.warn(...); continue` and raises `ValueError` if no updater succeeds; PlonePAS `MemberDataTool.deleteMemberData` catches `AttributeError` around `prop_manager.deleteUser`, silently leaving data; PlonePAS `GroupsTool.setRolesForGroup` calls `IRoleAssignerPlugin.assignRolesToPrincipal` directly, so the missing `setRolesForGroup` is less likely to be hit, but the interface is incomplete [S15][S16][S17]. | Implement `updateUser` (update `login` if supported or return `None`/`False` with documented behavior), `deleteUser` (no-op/cleanup as appropriate; properties live on user rows today), and `setRolesForGroup` (map to `assignRolesToPrincipal` or documented no-op/return). At minimum add methods so interface conformance checks and PlonePAS flows do not warn/fail. |
| `PropertiesUpdated` event | Current PAS 4.4 `events.PropertiesUpdated(principal, properties)` accepts two args; plugin's `try/except TypeError` BBB fallback is harmless [S18]. | Optional cleanup; no compatibility blocker. |
| `MutablePropertySheet` | Subclasses PAS `UserPropertySheet`; implements `IMutablePropertySheet` (`canWriteProperty`, `setProperty`, `setProperties`) [S19]. `get(self, key, default)` lacks a default value for `default`; pre-existing signature quirk. | Optional: `get(self, key, default=None)` for mapping compatibility. |
| `PloneGroup` usage | `PloneGroup(group_id, None)` in `getGroupById` and `PloneGroup(g.zope_id)` in `getGroups` work because `PloneUser.__init__(self, id, login=None)` in PlonePAS 9.0.0 accepts one or two args [S20]. | None. |
| `addPlugin.zpt` form field binding (lines 24, 28, 32) | `principal_model` and `group_model` inputs use `tal:attributes="value request/user_model|..."` instead of `request/principal_model` / `request/group_model`. | Fix template attribute expressions. |
| `getPropertiesForUser` cache mutable dict | `ZCacheable_set(data, ...)` then `data.pop("id", None)` mutates the dict after caching; cache contents may omit `id`. Pre-existing behavior, tests pass. | Optional cache-copy fix (`data.copy()`). |

### 3.2 `src/pas/plugins/sqlalchemy/model.py`

| Item | Finding | Minimal change |
|---|---|---|
| `sqlalchemy.orm` imports | `declarative_base`, `synonym_for`, `relationship`, `association_proxy` all import and work on SQLAlchemy 2.0.59 and 2.1.10. `Base.metadata.create_all` creates all 5 tables; joined-table inheritance (`Principal`/`User`/`Group`), polymorphic identity, password `synonym_for`, role association proxy, and `Group.members`/`Principal.groups` backref were exercised successfully under both SQLAlchemy versions [S7][S8]. | None required for ORM compatibility. |
| `RoleAssignment.__repr__` (lines 76–80) | Returns `(...).encode("utf-8")` → `bytes`; under Python 3 `repr()` raises `TypeError: __repr__ returned non-string (type bytes)` (verified). | Remove `.encode("utf-8")`; return a `str`. |
| `Group.__repr__` (lines 194–195) | Same `.encode("utf-8")` bug → `TypeError` under Python 3 (verified). | Remove `.encode("utf-8")`; return a `str`. |
| `functions.now()` defaults (lines 108–109) | `default=functions.now()` evaluates a SQL function expression; verified inserts get distinct current timestamps on SQLite 2.1.10, so not a functional blocker, but `default=functions.now` (callable) or `server_default=...` is cleaner. | Optional correctness cleanup. |
| Legacy `Session.query` API | `session.query(...)` / `Query.count()` remain supported in SQLAlchemy 2.0/2.1 (tests pass); not a 2.0 blocker, but future migration to `select()` is advisable. | Not required for minimal Plone 6.2 compatibility. |
| Security note (out of compatibility scope) | Password storage uses `hashlib.sha1(password + salt)` with 12-char `random.sample` salt; weak legacy scheme. | Separate security hardening task; do not conflate with compatibility patch. |

### 3.3 `setuphandlers.py`, `setup_db.py`, `__init__.py`

- `setuphandlers.py` uses `plugin.Plugin`, `pas._setObject`, `pas.manage_delObjects`, `provider.manage_activateInterfaces([...])`; all interfaces named in the list (`IGroupEnumerationPlugin`, etc.) exist in PAS 4.4/PlonePAS 9.0.0. `pas.plugins.sqlalchemy` tests call `install_pas_plugin` successfully [S8][S15]. No compatibility blocker.
- **Table creation:** as noted, `setuphandlers.install()` does not call `setup_db.prepare`; only the optional ZCML engine `setup=` callback does. Correct README or add conditional setup if desired.
- `__init__.py`:
  - `Products.PluggableAuthService.PluggableAuthService.MultiPlugins` and `registerMultiPlugin` still exist in PAS 4.4 [S21].
  - `AccessControl.Permissions.add_user_folders` exists in AccessControl 7.9 [S12].
  - `context.registerClass(..., permission=..., icon=..., constructors=..., visibility=None)` matches `App.ProductContext.ProductContext.registerClass` in Zope 6.4; `icon` is documented “No longer used” but still accepted and `visibility=None` is valid [S22]. `<five:registerPackage ... initialize=".initialize"/>` is a valid directive in Zope 6.4 `OFS/meta.zcml` and schedules `initialize` at product load [S13].
  - Icon path points at `www/sql.png`; ensure packaging includes it (see §3.6).

### 3.4 `configure.zcml` and GenericSetup profiles

- `<five:registerPackage package="." initialize=".initialize" />`: valid in Zope 6.4 (`OFS/meta.zcml` defines `five:registerPackage`; `OFS/metaconfigure.py` registers package product and defers `initialize`) [S13]. No change required.
- `<include package="Products.GenericSetup" file="meta.zcml" />`: `meta.zcml` exists in Products.GenericSetup 5.2; provides `registerProfile`, `importStep`, etc. [S23].
- `<genericsetup:registerProfile ... for="Products.CMFPlone.interfaces.IPloneSiteRoot" />`:
  - GenericSetup 5.2 `IRegisterProfileDirective` supports `for_` / `for` and `directory`, `provides`; registration works [S23].
  - However `Products.CMFPlone.interfaces.IPloneSiteRoot` is a **deprecated compatibility alias** in Plone 6.2.4: `Products/CMFPlone/interfaces/__init__.py` imports `zope.deferredimport.deprecated` and maps `IPloneSiteRoot="plone.base.interfaces.siteroot:IPloneSiteRoot"` (removed in Plone 7) [S24]. `plone.base.interfaces` exports `IPloneSiteRoot` directly in plone.base 4.0.3 [S14].
  - **Minimal change:** use `for="plone.base.interfaces.IPloneSiteRoot"` and declare `plone.base>=4.0.0` (or rely on Plone 6.2) instead of the deprecated CMFPlone alias.
- Profile directories `profiles/install` and `profiles/uninstall`:
  - Both contain valid XML `import_steps.xml` with marker `.txt` files; XML well-formedness verified; `Products.GenericSetup.tool` reads profile `import_steps.xml` via `_updateImportStepsRegistry` when applying a profile, and import/export step registries support the `<import-step>` format [S23]. No compatibility blocker.
  - **No `metadata.xml`** in either profile. GenericSetup 5.2 `ProfileMetadata.__call__` returns `{}` when `metadata.xml` is absent, so this does not crash; however modern profiles should include `<metadata><version>...</version></metadata>` for upgrade/version tracking. Optional but recommended.
  - Uninstall intentionally keeps database tables (README documents this); no code issue.
- `i18n_domain="pas.plugins.sqlachemy"` typo (missing `l`) — cosmetic only.

### 3.5 Tests

- Legacy `ZopeTestCase.installProduct(...)` / `ZopeTestCase.app()` still exist in Zope 6.4 `Testing/ZopeTestCase/ZopeLite.py` and `Testing/ZopeTestCase/base.py`; test suite ran successfully against Zope 6.4 / PlonePAS 9.0.0 / PAS 4.4 / z3c.saconfig 2.1 / SQLAlchemy 2.0.59 and 2.1.10 (52 tests, 0 failures/errors) [S8][S13].
- PlonePAS 9.0.0 still exports `registerPluginTypes`, `activatePluginInterfaces`, `setupAuthPlugins` with compatible signatures; `PlonePAS.sheet.MutablePropertySheet` still exists; tests ran [S20][S8].
- Gaps/risks:
  - Tests **do not load the package `configure.zcml`** (`basetestcase.py` has `zcml.load_config('configure.zcml', pas.plugins.sqlalchemy)` commented out), so ZCML/profile/registerClass compatibility is not covered.
  - Tests do not exercise `sort_by`, model `__repr__`, `updateUser`, `deleteUser`, or ZMI template form rendering.
  - `ZopeTestCase` is legacy; migration to `plone.app.testing` / `pytest-plone` is recommended for long-term Plone 6.2 maintenance, though not strictly required for the current test run.

### 3.6 Packaging, namespaces, and buildout config

**Hard failure reproduced:** In a Python 3.12 venv with `setuptools==84.2.1` (the version pinned by current Plone 6.2 constraints [S4]) and `wheel`, running `pip wheel --no-deps --no-build-isolation .` on the unchanged worktree fails during metadata generation:

```
error: Namespace package problem: pas is a namespace package, but its
__init__.py does not call declare_namespace()! Please fix it.
```

Also emits `SetuptoolsDeprecationWarning: The namespace_packages parameter is deprecated` and warnings for removed `tests_require`/`test_suite` distribution options [S8][S3].

Cause: `setup.py` declares `namespace_packages=['pas', 'pas.plugins']`, but `src/pas/__init__.py` and `src/pas/plugins/__init__.py` are empty files (no `pkg_resources.declare_namespace`), and Plone 6.2/setuptools 84 removed `pkg_resources` namespace support [S2][S3].

**Verified minimal packaging fix (tested in a temporary copy):**
1. Delete `src/pas/__init__.py` and `src/pas/plugins/__init__.py` (convert `pas` and `pas.plugins` to PEP 420 native namespaces).
2. In `setup.py`, remove `namespace_packages=['pas', 'pas.plugins']`; replace `find_packages("src")` with `find_namespace_packages("src", include=["pas.plugins.sqlalchemy", "pas.plugins.sqlalchemy.tests"])` (or equivalent `pyproject.toml` `[tool.setuptools.packages.find]` with `namespaces = true` and explicit include/exclude to avoid treating `profiles/`, `templates/`, `www/` as packages).
3. With those two changes in a temp copy, `pip wheel --no-deps --no-build-isolation .` under setuptools 84.2.1 built successfully and the wheel contained all `.py` files plus `profiles/install/*`, `profiles/uninstall/*`, `templates/addPlugin.zpt`, and `www/sql.png` (wheel listing verified) [S8].
4. Add `pyproject.toml` build-system (e.g. `setuptools>=68.2` compatible with Plone 6.2's setuptools 84.x) or keep setup.py but remove `tests_require`/`test_suite` warnings and move test deps to extras. Do not follow the docs' older `<80` setuptools ceiling uncritically: Plone 6.2's current constraints pin 84.2.1 and native namespaces work with it [S3][S4].
5. Add `python_requires=">=3.11"`; update classifiers to Plone 6.2 and Python 3.11–3.14/3.15 as applicable; update `Framework :: Zope2`/`Plone :: 5.1/5.2/6.0` classifiers.
6. Update dependency minimums:
   - `z3c.saconfig>=2.1` (or `>=2.0` for Python 3.9/3.10 if ever needed; for Plone 6.2 >=3.11 use 2.1)
   - `zope.sqlalchemy>=4.2` (native namespace + SQLAlchemy 2.1 support)
   - `SQLAlchemy>=2.0` (or rely on zope.sqlalchemy's exclusion of 2.0.32–35; keep verified support for 2.0.59/2.1.10)
   - `Products.PlonePAS>=9.0.0` (Plone 6.2 pin); add direct `Products.PluggableAuthService>=4.4`; `DateTime>=6` (current); add `plone.base>=4.0.3` if retaining the `plone.base.utils` import, or remove the unused import/functions.
   - `setuptools` is not needed as a runtime dependency after removing pkg_resources namespaces; keep only as build dependency if desired.
7. Entry point `[z3c.autoinclude.plugin] target = plone` still works with Plone 6.2's `plone.autoinclude 3.0.1`: its loader explicitly implements `load_z3c_packages` and docs say existing `z3c.autoinclude.plugin` entry points still work [S25]. Optionally switch to:
   ```
   [plone.autoinclude.plugin]
   target = plone
   module = pas.plugins.sqlalchemy
   ```
   (`module` is useful if project/import names differ; here they are the same) [S25]. No hard requirement.

**Buildout/legacy config risk:** `base.cfg`, `plone-5.1.x.cfg`, and `versions.cfg` are legacy Plone 4/5-era buildout configuration. `versions.cfg` pins old Python-2-era tooling (`plone.recipe.codeanalysis = 2.1`, `flake8 = 2.3.0`, `flake8-coding = 1.2.2`, `coverage = 3.7.1`, `Sphinx = 1.3.1`, etc.), and there is no Plone 6.2 environment config. These cannot sensibly install on Python 3.11+/Plone 6.2 and should be replaced by a Plone 6.2 pip/pyproject setup or a modern buildout config if buildout must be retained. `MANIFEST.in` (`graft src`) is fine for source distributions; wheel data-file inclusion was confirmed in the native-namespace build test.

**README/documentation corrections needed:**
- Remove/replace the `collective.saconnect` alternative for Plone 6.2 (2.0.1 is Python-2-only; see §2) [S10].
- Correct the claim that tables are created automatically on install; clarify the engine `setup="pas.plugins.sqlalchemy.setup_db.prepare"` or programmatic `setup_db.prepare(engine)` requirement.
- Fix the malformed README ZCML example `url="url="postgresql://...""` to a single `url="postgresql://..."`.
- Optionally fix `i18n_domain` typo and ZMI `addPlugin.zpt` `request/user_model` bindings.

---

## 4. Concrete minimal compatibility changes (prioritized)

### Required blockers

1. **Convert `pas` / `pas.plugins` to PEP 420 native namespaces** (`src/pas/__init__.py`, `src/pas/plugins/__init__.py`, `setup.py` `namespace_packages`/`find_packages`), and verify wheel/sdist build with setuptools 84.2.1 (Plone 6.2 pin).
2. **Declare supported Python and dependency minimums** in `setup.py`/`pyproject.toml`: `python_requires=">=3.11"`; `z3c.saconfig>=2.1`; `zope.sqlalchemy>=4.2`; `SQLAlchemy>=2.0` (or leave resolver with zope.sqlalchemy >=4.2); `Products.PlonePAS>=9.0.0`; direct `Products.PluggableAuthService>=4.4`; `plone.base>=4.0.3` if using `plone.base`; update classifiers.
3. **Fix `graceful_recovery` with `functools.wraps(func)`** so AccessControl security decorators attach to the real method names and import no longer emits conflicting security declaration warnings.
4. **Fix `_enumerate(sort_by=...)` to use `getattr(cls, propmap[sort_by])`** (and remove undefined `v` / ignore unknown criteria) and add a test for `sort_by`.
5. **Fix Python 3 `__repr__` bytes returns in `model.RoleAssignment.__repr__` and `model.Group.__repr__`** (remove `.encode("utf-8")`).
6. **Switch ZCML profile `for=` to `plone.base.interfaces.IPloneSiteRoot`** to avoid the deprecated Plone 6.2 `Products.CMFPlone.interfaces` compatibility alias (or retain only if explicit Plone 6.1 compatibility is required; it works in 6.2.4 with deprecation).

### Required for complete PAS interface conformance / Plone flows

7. **Add missing interface methods** on `Plugin`:
   - `updateUser(user_id, login_name)` (implement login update or documented `None`/`False`);
   - `deleteUser(user_id)` (no-op or property cleanup);
   - `setRolesForGroup(group_id, roles=())` (delegate to `assignRolesToPrincipal` or documented no-op).
8. **Clarify/fix table bootstrap behavior** either by documenting that `setup_db.prepare` must be wired to the engine `setup=`/called programmatically, or by invoking it during install when a session/engine is available (careful: install intentionally must not require a configured DB per historical CHANGES notes).

### Recommended modernization / low risk

9. Replace `collective.saconnect` README guidance; fix README `url="url=...` typo; add `metadata.xml` to profiles; correct `addPlugin.zpt` model field bindings.
10. Remove unused `safeencode`/`safedecode` and `plone.base.utils` import (or keep and declare dependency); clean up old BBB `PropertiesUpdated` fallback if dropping old PAS support.
11. Optionally migrate `[z3c.autoinclude.plugin]` to `[plone.autoinclude.plugin]` with explicit `module = pas.plugins.sqlalchemy`; add `pyproject.toml`; remove `tests_require`/`test_suite`; update/replace legacy buildout configs and pins; migrate tests from `ZopeTestCase` to `plone.app.testing`/`pytest-plone`.
12. Optionally migrate `Session.query`/`Query.count` to SQLAlchemy 2.0 `select()`/`scalar` APIs and change `functions.now()` defaults to callable/server defaults; not required for current compatibility.

---

## 5. Residual risks

- **Python 3.15:** CMFPlone 6.2.4 declares 3.15 support, but z3c.saconfig 2.1 classifiers/Requires-Python metadata cover 3.11–3.14 only (Requires-Python `>=3.11` technically allows 3.15, but no classifier/test guarantee) [S1][S5]. Re-verify when claiming 3.15 support.
- **Unpinned SQLAlchemy 2.0.32–2.0.35:** if a consuming project constrains SQLAlchemy to one of those, zope.sqlalchemy 4.2 conflicts by design; add explicit `!=2.0.32..!=2.0.35` documentation/pin or rely on resolver conflict [S6].
- **Native namespace mixing:** Plone 6.2 warns that mixing old `pkg_resources` namespace packages with native namespaces can cause startup `ModuleNotFoundError`. Ensure all `pas.*`/`z3c.*`/`zope.*` dependencies resolve to native-namespace versions; this is why minimum pins on z3c.saconfig 2.0+/zope.sqlalchemy 4.0+ matter [S2].
- **Security decorator fix changes runtime behavior:** once `functools.wraps` is added, methods marked `@security.private` will actually be restricted as intended; test ZMI/PAS flows after the change to ensure no caller depended on the accidental broad access.
- **Test gap:** current tests do not load package ZCML, install profiles, ZMI template, or full Plone 6.2 site; add a small ZCML/profile smoke test (e.g., load `pas.plugins.sqlalchemy` ZCML and run profile install/uninstall with `plone.app.testing`) as part of the compatibility PR.
- **Transaction/session setup at startup:** with ZCML `<engine setup="...">`, `z3c.saconfig` creates the engine eagerly during ZCML processing; an unreachable database blocks Zope startup. This matches the addon's existing README approach but should be an operational note.

---

## 6. Sources

[S1] Products.CMFPlone 6.2.4 PyPI package metadata (`Requires-Python: >=3.11`, classifiers Python 3.11–3.15), inspected from wheel `products_cmfplone-6.2.4-py3-none-any.whl`; https://pypi.org/project/Products.CMFPlone/6.2.4/

[S2] Plone 6.2 upgrade guide, “Upgrade Plone 6.1 to 6.2” — Python 3.14, native namespaces, setuptools 82 removal of pkg_resources: https://6.docs.plone.org/backend/upgrading/version-specific-migration/upgrade-to-62.html (source: https://6.docs.plone.org/_sources/backend/upgrading/version-specific-migration/upgrade-to-62.md)

[S3] Plone developer guide, “Native namespace” (PEP 420 migration; setuptools >=68.2 build backend guidance): https://6.docs.plone.org/developer-guide/native-namespace.html and setuptools history v82.0.0: https://setuptools.pypa.io/en/latest/history.html#v82-0-0

[S4] Plone 6.2 current buildout constraints: https://dist.plone.org/release/6.2-latest/versions.cfg (pins `Plone = 6.2.4`, `Products.PlonePAS = 9.0.0`, `Products.PluggableAuthService = 4.4`, `Products.GenericSetup = 5.2`, `AccessControl = 7.9`, `plone.base = 4.0.3`, `plone.autoinclude = 3.0.1`, `plone.protect = 6.0.2`, `setuptools = 84.2.1`, `horse-with-no-namespace = 20260202.0`)

[S5] `z3c.saconfig==2.1` PyPI metadata, changelog, and wheel source (`z3c/saconfig/__init__.py`, `scopedsession.py`, `utility.py`, `zcml.py`, `meta.zcml`, `interfaces.py`, `tests.py`), inspected from `z3c_saconfig-2.1-py3-none-any.whl`; https://pypi.org/project/z3c.saconfig/2.1/

[S6] `zope.sqlalchemy==4.2` PyPI metadata/changelog and wheel source (`zope/sqlalchemy/datamanager.py`, `__init__.py`), inspected from `zope_sqlalchemy-4.2-py3-none-any.whl`; https://pypi.org/project/zope.sqlalchemy/4.2/

[S7] SQLAlchemy 2.1.10 and 2.0.59 PyPI packages; runtime tests against extracted/installed wheels, including `Session(autocommit=False)` signature and ORM behavior; https://pypi.org/project/SQLAlchemy/

[S8] Local verification run on 2026-12-18, Python 3.12.3, isolated venv with Zope 6.4, AccessControl 7.9, Products.PlonePAS 9.0.0, Products.PluggableAuthService 4.4, Products.GenericSetup 5.2, Products.CMFCore 3.9, plone.base 4.0.3, z3c.saconfig 2.1, zope.sqlalchemy 4.2, SQLAlchemy 2.0.59 and 2.1.10:
  - `python -m zope.testrunner --test-path=src -s pas.plugins.sqlalchemy` → 52 tests, 0 failures/errors with both SQLAlchemy versions;
  - `z3c.saconfig.tests.test_suite()` → passes on SQLAlchemy 2.1.10 (on 2.0.59 only doctest URL rendering expectation differs);
  - ZCML named-session integration script (`<engine name="pas" ... setup="pas.plugins.sqlalchemy.setup_db.prepare"/>`, `<session name="pas.plugins.sqlalchemy" engine="pas"/>`, `named_scoped_session("pas.plugins.sqlalchemy")`) → tables created, user committed/queried via `transaction`;
  - model checks: Group/RoleAssignment `repr()` bytes TypeError; `User['zope_id']` TypeError on SQLAlchemy 2.0.59/2.1.10;
  - packaging build check under setuptools 84.2.1: unchanged tree fails; native-namespace temp copy builds wheel with all profile/template/icon data files.

[S9] `src/pas/plugins/sqlalchemy/setup_db.py` (current worktree) — `Base.metadata.create_all(engine)`.

[S10] `collective.saconnect 2.0.1` sdist source (`setup.py`, `src/collective/saconnect/storage.py`, `genericsetup.py`, `browser/panel.py`), inspected from PyPI `collective.saconnect-2.0.1.tar.gz`; https://pypi.org/project/collective.saconnect/2.0.1/

[S11] AccessControl 7.9 wheel source: `AccessControl/SecurityInfo.py` lines 79–85 (conflicting declaration warning), 125–154 (decorators use `func.__name__`), `AccessControl/class_init.py` `InitializeClass`, `AccessControl/Permissions.py` `add_user_folders`, `AccessControl/SecurityManagement.py` `getSecurityManager`; https://pypi.org/project/AccessControl/7.9/

[S12] Products.CMFCore 3.9 wheel source: `Products/CMFCore/utils.py` `getToolByName`.

[S13] Zope 6.4 wheel source: `OFS/meta.zcml` (`five:registerPackage`), `OFS/metaconfigure.py` (`registerPackage`, `registerClass`), `OFS/Cache.py` (`Cacheable`, `ZCacheable_*`), `Products/PageTemplates/PageTemplateFile.py`, `App/ProductContext.py` (`registerClass` signature incl. `icon`, `visibility`), `App/Management.py` (`manage_page_header`), `Testing/ZopeTestCase/ZopeLite.py` (`installProduct`), `Testing/ZopeTestCase/base.py` (`app`, `close`); https://pypi.org/project/Zope/6.4/

[S14] plone.base 4.0.3 wheel source: `plone/base/utils.py` (`safe_text`, `safe_bytes`, only `safeToInt` deprecated), `plone/base/interfaces/__init__.py` exports `IPloneSiteRoot`, `plone/base/interfaces/siteroot.py`; https://pypi.org/project/plone.base/4.0.3/

[S15] Products.PluggableAuthService 4.4 wheel source: `Products/PluggableAuthService/interfaces/plugins.py` (`IAuthenticationPlugin`, `IUserAdderPlugin`, `IRoleAssignerPlugin`, `IUserEnumerationPlugin` including `updateUser`, `IPropertiesPlugin`, `IGroupsPlugin`, `IRolesPlugin`, `IGroupEnumerationPlugin`), `PluggableAuthService.py` (`_updateLoginName` handling missing `updateUser`, `MultiPlugins`/`registerMultiPlugin`), `permissions.py` (`ManageUsers`, `ManageGroups`, `SetOwnPassword`), `events.py` (`PropertiesUpdated`), `plugins/BasePlugin.py`; https://pypi.org/project/Products.PluggableAuthService/4.4/

[S16] Products.PlonePAS 9.0.0 wheel source: `Products/PlonePAS/interfaces/plugins.py` (`IUserManagement`, `IMutablePropertiesPlugin.deleteUser`), `Products/PlonePAS/tools/memberdata.py` (`deleteMemberData` catches `AttributeError`), `Products/PlonePAS/interfaces/propertysheets.py` (`IMutablePropertySheet`); https://pypi.org/project/Products.PlonePAS/9.0.0/

[S17] Products.PlonePAS 9.0.0 wheel source: `Products/PlonePAS/interfaces/group.py` (`IGroupManagement.setRolesForGroup`, `IGroupIntrospection`), `Products/PlonePAS/tools/groups.py` (`setRolesForGroup` uses `IRoleAssignerPlugin`), `Products/PlonePAS/setuphandlers.py` (`activatePluginInterfaces`, `setupAuthPlugins`, `registerPluginTypes`).

[S18] Products.PluggableAuthService 4.4 `events.py` (`PropertiesUpdated(principal, properties)`); Products.PlonePAS 9.0.0 test helpers (`registerPluginTypes`, `MutablePropertySheet`).

[S19] Products.PluggableAuthService 4.4 `UserPropertySheet.py` and Products.PlonePAS 9.0.0 `sheet.py` / `interfaces/propertysheets.py`.

[S20] Products.PlonePAS 9.0.0 `plugins/ufactory.py` (`PloneUser.__init__(self, id, login=None)`), `plugins/group.py` (`PloneGroup(PloneUser)`), `setuphandlers.py` signatures.

[S21] Products.PluggableAuthService 4.4 `PluggableAuthService.py` (`MultiPlugins`, `registerMultiPlugin`).

[S22] Zope 6.4 `App/ProductContext.py` `registerClass` implementation; `App/Management.py` (`manage_page_header`).

[S23] Products.GenericSetup 5.2 wheel source: `Products/GenericSetup/zcml.py` (`IRegisterProfileDirective` with `for_`, `importStep`), `meta.zcml`, `metadata.py` (`ProfileMetadata` returns `{}` without `metadata.xml`), `tool.py` (`_updateImportStepsRegistry`), `registry.py` (`ImportStepRegistry.registerStep`, import-steps parser); https://pypi.org/project/Products.GenericSetup/5.2/

[S24] Products.CMFPlone 6.2.4 wheel source: `Products/CMFPlone/interfaces/__init__.py` (deprecated deferred alias `IPloneSiteRoot="plone.base.interfaces.siteroot:IPloneSiteRoot"`).

[S25] plone.autoinclude 3.0.1 wheel source and METADATA (`plone/autoinclude/loader.py`: `load_z3c_packages`, `load_own_packages`; docs: `[z3c.autoinclude.plugin] target = plone` “still works”, optional `[plone.autoinclude.plugin]` with `target`/`module`); https://pypi.org/project/plone.autoinclude/3.0.1/

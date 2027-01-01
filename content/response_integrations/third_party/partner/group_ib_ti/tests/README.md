# Tests

Local tests for the Group-IB TI integration, built on Google's
[`integration_testing`](https://github.com/chronicle/content-hub/tree/main/packages/integration_testing)
framework: the real `soar_sdk` runs with a mocked platform (input context, configuration,
context store, output streams) and the Group-IB API is replaced by an in-memory product
(`tests/core/`) that answers from synthetic, generated fixtures (`tests/fixtures/`).

```
tests/
├── conftest.py            fixtures: `gib` (mock API state), `gib_session` (patched into the SDK), no sleep
├── config.json            integration configuration used by the action tests
├── core/
│   ├── product.py         MockGroupIBTI - what the API "contains" for one test
│   └── session.py         GroupIBTISession - routes /api/v2/* to the product, records every request
├── fixtures/
│   ├── generate.py        writes every fixture (synthetic)
│   └── ti/                the generated responses (one per row of INDEX.md: file -> endpoint -> what it shows) + the penguin
├── test_actions/          one module per action (test_enrich_ioc.py, test_get_risk_score.py, test_search_compromised_email.py,
│                          test_search_cve.py, test_search_ti.py, test_get_whois.py share enrich_helpers.py; test_ping.py)
│                          Search TI: test_search_ti_targets.py / test_search_ti_insight.py pin the direct target pulls;
│                          the older Search TI suites pin the /search path with `Also ask global search` on (conftest.py: search_path_only)
├── test_core/             the core modules in isolation (errors, feed, masking, scoring, whois, config/definitions, fixture guard)
├── test_connectors/       the two connectors
├── test_resilience/       every entry point x every server failure class
└── test_defaults/         the framework's import test
```

## Run

From the integration folder:

```bash
.venv/bin/python -m pytest tests            # plain
.venv/bin/python -m pytest tests -ra         # also list the expected failures and why
mp test --integration <folder name>          # what the content-hub CI runs (needs uv + mp)
```

`mp test` creates `.venv` with `uv sync --dev`, puts `<venv>/site-packages/soar_sdk` on
`PYTHONPATH` and runs `pytest --json-report ./tests`. `tests/conftest.py` does the same path
setup itself, so plain pytest gives the same result.

### One-off environment setup without `uv` (the dev container)

`pyproject.toml` points at wheels in a content-hub checkout (`../../../../../packages/...`), so the environment is
built with this folder inside one, at `content/response_integrations/third_party/partner/<integration>`:

```bash
uv sync --dev
```

Where `uv sync` cannot be used, install the lock's export without resolving it again:

```bash
uv export --frozen --no-hashes --no-emit-project -o /tmp/locked-requirements.txt
python -m pip install --no-deps -r /tmp/locked-requirements.txt
```

`--no-deps` matters: `pyproject.toml` overrides some exact pins of the TIPCommon wheel (`[tool.uv]
override-dependencies`), and pip, resolving the list again, refuses the install over those pins.

TIPCommon is **dev-only** here: the integration itself no longer imports it (the SDK's own `extract_*_param` methods
are used), but the `integration_testing` framework does.

## Conventions

- **Import the integration as `group_ib_ti`** (`from group_ib_ti.actions import ping`). That is the
  folder name in content-hub; `conftest.py` aliases this checkout to it because `google-secops-ti-soar`
  is not a Python identifier and pytest cannot build a package from it.
- **A test is either a characterisation or a ticket.** Characterisations pin what the code does today,
  including behaviour we intend to change (each says so in a comment with the plan item). Tickets are
  `@pytest.mark.xfail(strict=True, reason="AI-xxxx (...)")` tests that describe the fixed behaviour;
  they fail today and *must* start passing — and lose the marker — in the batch that closes the ticket.
- **Never call the live API from here.** `gib_session` is autouse and raises on any route it does
  not know, so a new endpoint shows up as a `ValueError` naming the path.
- **Fixtures are synthetic and generated.** `tests/fixtures/generate.py` writes every file under
  `tests/fixtures/ti/` from documented response shapes with invented values (reserved IP ranges,
  `.example` / `.invalid` hosts, SHA-derived ids); `test_core/test_fixtures.py` fails when a file on
  disk differs from the generator. Never copy a live or masked capture into this repo — it is public.
  New shapes come from the API research (which keeps the live captures) and are added as
  builders in the generator; `tests/fixtures/ti/INDEX.md` says which observation each shape mirrors.

## Build and import (for the manual checks)

`mp build` was run on this tree on 2026-11-19 (mp 1.35.7) and produces the platform format; `mp validate` and
`mp pack` have not been run as commands. With the integration checked out as
`content/response_integrations/third_party/partner/group_ib_ti` inside a content-hub clone:

```bash
uv tool install mp --from "git+https://github.com/chronicle/content-hub.git#subdirectory=packages/mp"
mp validate integration group_ib_ti            # structure and metadata
mp build integration group_ib_ti               # -> the deconstructed platform format (.def/.actiondef/.connectordef)
mp pack integration group_ib_ti --non-interactive   # -> importable ZIP in the configured `out` dir
```

The ZIP is what you import in the SOAR IDE. Importing it into a tenant has not been tested yet. Open points: whether
`mp pack --beta <Name>` installs cleanly next to the production integration (the SDK reads the configuration by
integration instance when there is one and by the provider name `Group-IB TI` otherwise), and the tenant runtime Python
version.

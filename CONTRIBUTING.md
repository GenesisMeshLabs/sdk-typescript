# Contributing to genesis-mesh-sdk

Thank you for your interest in contributing. This document covers how to set up
the development environment, run tests, and submit changes.

---

## Prerequisites

| Tool | Minimum version |
|------|----------------|
| Node.js | 22 (`engines`; CI runs 22 and 24) |
| npm | 10 |
| TypeScript | installed via `npm ci` |
| Python | 3.12 with the core installed, for `npm run test:e2e` only |

---

## Set up

```sh
git clone https://github.com/GenesisMeshLabs/sdk-typescript.git
cd sdk-typescript
npm ci
```

Verify the checks pass before making any changes (CI runs the same):

```sh
npm run typecheck
npm run build
npm run test:package   # the ESM and CJS entry points, from the built package
npm run check:types    # arethetypeswrong on the packed tarball
npm run api:check      # the committed API report matches the build
npm run test:coverage  # the tests, with the coverage floors
```

A public API change updates the API report: run `npm run api:update` after
`npm run build` and commit `etc/genesis-mesh-sdk.api.md` (see
[docs/architecture.md](docs/architecture.md#ratchets)).

---

## Project structure

[docs/architecture.md](docs/architecture.md) is the map: what each module of `src/`
holds, the layers and the direction imports may point (enforced by
`tests/architecture.test.ts`), how a call and a verification flow through the
code, and **where a change goes**: the files a new record kind, route, error
code, vector update or holder change touches, and the check that fails if one
is missed. Read it before adding or changing source files.

`src/canonical-registry.ts` is generated from the `field_registry.json` suite;
`gm_contract.py sync` runs `npm run sync:registry` for you (see *Contract
bundle* below).

---

## Contract bundle

The vector suites in `tests/fixtures/conformance/` are copies of the core's
contract bundle, pinned in `contract-bundle/bundle.lock`
(`contract-bundle/consumer.json` names the files; `scripts/gm_contract.py` is
the core's tool, vendored). Never edit the copies: move the pin.

```sh
python scripts/gm_contract.py status                  # the pin and the newest released bundle
python scripts/gm_contract.py sync --version X.Y.Z --verify-signature   # pin a core release
python scripts/gm_contract.py fragment --write        # its changelog fragment
python scripts/gm_contract.py conformance             # what CI's "Contract bundle" runs
```

`sync` copies the files, runs `node scripts/sync-canonical-registry.mjs` and
writes the lock; `--verify-signature` needs `cosign`. While a core change is
unreleased, `sync --core-ref <commit on core main>` pins that commit (it
cannot be released), and `sync --core-path ../genesismesh` tries a local core
checkout (its lock fails CI, so it cannot be merged by accident).
`conformance` runs the Jest suite after `npm ci`.

CI's "Contract bundle" checks the copies against the pin online and that the
tests ran every vector the `governed` tier requires (receipts). "Live
contract" runs the end-to-end tests against the core commit the pin names.
Two scheduled workflows are never required: `canary.yml` runs the vectors
and the end-to-end tests against core `main` and opens an issue when they
break, and `contract-pin.yml` opens an issue when the core releases a newer
bundle.

---

## Making changes

### Branching

Branch from `main`. Use the pattern `{type}/{short-description}`:

```
feat/add-consensus-threshold-param
fix/datasource-required-fields
docs/update-raw-admin-examples
```

### Commit messages

Follow [Conventional Commits](https://www.conventionalcommits.org/):

```
feat(attestation): add optional subject_public_key param
fix(errors): handle nested NA error format correctly
docs(readme): correct evidence verdict values
test(consensus): add negative test for threshold below vote count
chore(deps): update ts-jest to 29.4
```

Scope is the module or area changed: a module of `src/` (see the module table
in [docs/architecture.md](docs/architecture.md)), such as `policy`,
`evidence-store`, `grants` or `outbox`, or `sdk`, `ci` or `docs`.

### Code style

- `strict: true` TypeScript throughout — no `any` in `src/`
- snake_case field names on all types (matches the NA wire format)
- No comments explaining what the code does — only non-obvious invariants
- No `console.log` in `src/`

### Tests

A client method gets a row in the route table (`tests/sdk-routes.test.ts`),
which checks the method, the path, admin signing and the body, and tests in
`tests/{domain}.test.ts`:

1. Happy-path — mocked response returns the correct shape
2. Error — NA 4xx → typed SDK error with correct `.code`

Use `helpers.ts`:

```typescript
import { jest } from '@jest/globals';
import { generateTestKeyPair, mockFetch, buildTransport } from './helpers.js';
```

A bug fix comes with the test that fails without it: say in the pull request
which test it is and that you saw it fail on the parent commit.

Run the full suite:

```sh
npm test
```

---

## NA protocol constraints

Before adding a new sub-client method, check the constraints table in
[AGENT.md](AGENT.md). Common traps:

- Evidence `verdict` must be `"allow" | "block" | "escalate" | "warn"`
- Roles must use a `role:` prefix (`role:client`, `role:anchor`, etc.)
- `DataSourceDescriptor` requires `source_type` and `owner_sovereign_id`
- Agreement `accept` requires the NA to hold a prior recognition treaty

---

## Pull requests

- Keep PRs focused — one feature or fix per PR
- Include a test for every changed behaviour. A `fix:` pull request that
  changes source files must change a test (the "Regression test" check),
  unless the Maintainer labels it `no-test-needed`
- Add a changelog fragment, `changelog.d/<version>/<short-name>.md` (see
  [changelog.d/README.md](changelog.d/README.md)); never edit `CHANGELOG.md`,
  which only a `release/<version>` pull request changes. A breaking change, or
  one callers must act on, gets an `### Upgrading` note
- Run the checks above locally before opening the PR
- Fill in the PR template. Changes to workflows, vectors, signing and
  verification, the public API or `SECURITY.md` need the Maintainer's merge

If your change adds a new NA constraint discovered during testing, add it to
the **Known constraints** table in `AGENT.md`.

---

## Testing against a live NA

The unit tests mock HTTP. `npm run test:e2e` runs the SDK against a disposable
local Network Authority that `scripts/e2e_na.py` starts from the core. It uses
the core checkout next to this one (`../genesismesh/.venv`) or the interpreter
in `GM_E2E_PYTHON`:

```sh
GM_E2E_PYTHON=/path/to/python npm run test:e2e
```

The HA failover test also needs `GM_E2E_HA_DATABASE_URL` (an empty PostgreSQL
database) and nginx; without them it is skipped. CI sets `GM_E2E_REQUIRED=1`,
which makes a live test that cannot run, or a core feature the NA lacks, fail
instead of passing as skipped.

---

## Reporting issues

Use the GitHub issue templates:

- **Bug report** — unexpected behaviour, wrong types, broken build
- **Feature request** — new sub-client method, new NA route support

For security vulnerabilities, follow the process in [SECURITY.md](SECURITY.md).

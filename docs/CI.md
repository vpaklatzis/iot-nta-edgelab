# Paper-core continuous integration

The [GitHub Actions workflow](../.github/workflows/ci.yml) runs on pushes to
`main`, pull requests, and manual dispatch. All checks use the public checkout:
no dataset/model download, GPU, database, MQTT broker, or live benchmark is
required. Dependency installation and lint-tool downloads require network access.

## Checks

| Job | What it checks |
|---|---|
| Go (three-module matrix) | `gofmt` and fresh race-detector tests for the simulator, gateway, and dashboard; Go version comes from each `go.mod` |
| Frontend production build | Node.js 22, locked `npm ci`, TypeScript checks, and Vite production build |
| Python offline contracts | Python 3.12, CPU/classical dependencies plus pytest, dependency consistency, and the `offline` test selection |
| Repository and results | Public file boundaries, 10 MiB maximum per indexed blob, helper tests, exported-table/provenance verification, whitespace, Bash syntax, workflow lint, all Compose profiles, and Gitleaks history scanning |

The four frozen-dataset-dependent Python tests are expected to skip in a public
checkout. Source tests and table consistency do not re-estimate paper metrics or
recover unavailable captures. CI does not perform training, GPU inference, live
integration testing, or reset benchmark tables.

Formatting currently means `gofmt` plus Git's whitespace checks across the
entire current tree. It does not introduce Black/Prettier or reformat scientific
source and published results. Bash scripts receive syntax checks (`bash -n`);
actionlint validates workflow structure and expressions, with its optional
ShellCheck integration disabled. Frontend dependency vulnerability auditing is
not part of the production-build check.

## Run the checks locally

Use a clean clone to reproduce CI. In a research workspace, extra tests,
uncommitted source changes, local datasets, or environment overrides can change
the result. Do not add all workspace files merely to run these checks.
Commands below start at the repository root unless otherwise indicated.

For each Go module:

```sh
go -C coap-iot-simulator test -mod=readonly -race -count=1 ./...
go -C coap-mqtt-gateway test -mod=readonly -race -count=1 ./...
go -C iot-dashboard test -mod=readonly -race -count=1 ./...
git ls-files -z -- '*.go' | xargs -0 gofmt -l
```

The last command must print no filenames. CI explicitly fails if it does.
The race detector requires a C compiler and CGO support (available on the
Ubuntu 24.04 runner). Use Go 1.25.5 as declared in the modules.

With Node.js 22, from `iot-dashboard/frontend/`:

```sh
npm ci --no-audit --no-fund
npm run build
```

For Python, follow the [CPU environment setup](../IoT-NTA-Edge/PIPELINE.md#environments).
Both `requirements.gb-sidecar.txt` and `requirements-dev.txt` are required;
the CUDA training environment is not needed. From `IoT-NTA-Edge/`:

```sh
PYTHONDONTWRITEBYTECODE=1 venv/bin/python -m pytest -m offline -p no:cacheprovider -q
venv/bin/python -m pip check
```

Repository checks from the root:

```sh
python3 scripts/check_repository.py
python3 -m unittest discover -s scripts/tests -v
python3 scripts/export_paper_results.py --check
docker compose --env-file .env.example --profile '*' config --quiet
```

The repository checker reads the Git index, including staged blob sizes and
staged `.gitignore` rules. It ignores unstaged/private workspace contents and
rejects force-added files excluded by the public repository policy. Reviewed
classical bundles and compact results remain allowed. Unmerged index entries
and unsupported Git entry types fail rather than silently bypassing checks.
The default size ceiling is 10 MiB; increasing it or changing publication
boundaries requires an explicit review, not a force-add workaround.

On Linux x86_64, install the pinned verification binaries outside the checkout:

```sh
bash scripts/install_ci_tools.sh /tmp/iot-nta-ci-tools
/tmp/iot-nta-ci-tools/actionlint -shellcheck=""
/tmp/iot-nta-ci-tools/gitleaks git --config .github/gitleaks.toml --redact --no-banner --ignore-gitleaks-allow --log-opts="--all" .
```

The installer requires Bash, curl, GNU coreutils, and tar. It verifies fixed
SHA-256 digests before extracting the executables. Other platforms can install
the same versions from [actionlint releases](https://github.com/rhysd/actionlint/releases/tag/v1.7.12)
and [Gitleaks releases](https://github.com/gitleaks/gitleaks/releases/tag/v8.30.1).
The history scan checks every fetched ref; use a full clone, not a shallow one.
It does not inspect unstaged or untracked files. The configuration has one
narrow exception for the public `Gemma4ForConditionalGeneration` class name in
`IoT-NTA-Edge/src/merge.py`, which the generic token rule otherwise misidentifies
as a credential. Scanner regression tests require `GITLEAKS_BIN`; without it,
only those tests skip. CI sets it explicitly. Run them locally with:

```sh
GITLEAKS_BIN=/tmp/iot-nta-ci-tools/gitleaks python3 -m unittest discover -s scripts/tests -v
```

Before committing, also scan staged text changes with
`git diff --cached --no-ext-diff --no-color | /tmp/iot-nta-ci-tools/gitleaks stdin --redact --no-banner --ignore-gitleaks-allow`.
That supplemental stdin scan uses default rules and has no file-path context
for the exception; a change to the import above needs manual review or a
full scan of a clean staged snapshot.

Gitleaks extends its default rules, with inline `gitleaks:allow` bypasses disabled;
no broad suppression file or known-findings baseline is included. Investigate
findings before publication. A real credential must be revoked/rotated; merely
removing it from the current file does not remove it from history. Scanning is
a safeguard, not a guarantee that every secret type will be detected.

## Maintenance and rollout

Actions are pinned by full commit SHA. Tool archives are pinned by version and
digest in [the installer](../scripts/install_ci_tools.sh). Review upstream changes
and rerun checks when updating these pins. Go follows `go.mod`; Node.js and
Python use their declared major/minor lines. Hosted runner and Docker Compose
patch versions can change, so this is not an immutable benchmark environment.

The workflow has read-only repository permissions, does not retain checkout
credentials, and runs pull-request code with `pull_request`, not privileged
`pull_request_target`. It starts no services and publishes no artifacts or
credentials. Concurrent older runs for the same ref are canceled.

After pushing this commit, inspect the first Actions run. Required-check or
branch-protection settings are a separate repository-administration step; this
commit does not change them. CI does not include `FineTuning_RLVF` or publish
the deferred dataset snapshots.

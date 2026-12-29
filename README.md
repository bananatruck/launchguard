# LaunchGuard

[![Documentation](https://github.com/bananatruck/launchguard/actions/workflows/docs.yml/badge.svg)](https://github.com/bananatruck/launchguard/actions/workflows/docs.yml)
[![Rust](https://github.com/bananatruck/launchguard/actions/workflows/rust.yml/badge.svg)](https://github.com/bananatruck/launchguard/actions/workflows/rust.yml)

LaunchGuard checks a project before you deploy it.
It detects the framework, runs Trivy and OSV-Scanner, writes the deployment
configuration, and opens a pull request only after you approve its digest.
It refuses when it finds a leaked secret or a critical vulnerability.

Website: [bananatruck.github.io/launchguard](https://bananatruck.github.io/launchguard/)

> [!IMPORTANT]
> LaunchGuard never runs project code. It does not build, test, install, or
> repair the project, and it never claims a project is secure. Local builds in
> a sandbox and AI-assisted repair are [planned](docs/ROADMAP.md), not built.

## What it looks like

This is real output from the current `main`. The first project pins
`lodash` 4.17.11 and `vite` 2.9.12:

```console
$ launchguard pr . --repository example/bare-app --provider cloudflare-pages --scanner trivy --scanner osv-scanner
- `critical_vulnerability` (hard_block) — An unacknowledged critical dependency vulnerability is present.
- `not_locally_verified` (soft_block) — A container runtime is available but local verification was not run.
Error: publication is hard_block — this cannot be overridden
```

The same project with the dependencies updated:

```console
$ launchguard pr . --repository example/bare-app --provider cloudflare-pages --scanner trivy --scanner osv-scanner --allow-unverified
# Proposed pull request

- Repository: `example/bare-app`
- Branch: `launchguard/deploy-cloudflare-pages-cac5fc61816e` into `main`
- Title: Add Cloudflare Pages deployment configuration
- Plan digest: `f0b5514912447600ab35fa7f12bcdeca875c7fae8a65e4cd6bbd796b7f0caa03`

## Files this would add

- `wrangler.toml`
- `.env.example`

Nothing was pushed. Re-run with `--approve f0b5514912447600ab35fa7f12bcdeca875c7fae8a65e4cd6bbd796b7f0caa03` to open this pull request.
```

The second output is shortened. It also prints the permissions it needs and the
full pull request text.

## How it works

Every stage produces a typed, versioned record, and nothing that changes the
world happens without an approval bound to a content digest.

![The LaunchGuard pipeline, stage by stage, with preview and summary marked as planned](docs/assets/pipeline.svg)

Credentials are requested once, at publication, and never before. Everything up
to that point runs without signing in to anything.

## Two tracks

![Track A deploys with only the binary; Track B is planned and adds local verification with a container runtime](docs/assets/tracks.svg)

Provider build systems compile from source, so a local sandbox verifies a
deployment rather than being required to produce one. Track A works today: it
ends in a pull request, and the provider builds and serves the project after you
merge it. Track B is planned. It will use a container runtime to prove the build
before anything is published.

## Product principles

- **Deterministic evidence first.** Manifests, scanners, tests, and health
  checks are authoritative. AI is an explanation and remediation layer.
- **Local and free by default.** Core analysis, local inference, and preview do
  not require a paid API or subscription.
- **Constrained autonomy.** The engine cannot approve commands, credentials, publication, or paid resources.
- **No unknown code on the host.** No project code runs at all today. Planned
  builds will run only in a rootless container with explicit limits.
- **Everything is reviewable.** Commands, generated files, findings, model
  proposals, and verification results belong in an audit record.

## What works today

- Detects React/Vite, Next.js, FastAPI, and Rust Axum.
- Runs Trivy and OSV-Scanner and merges their findings into one schema.
- Generates Cloudflare Pages, Netlify, and Render configuration.
- Opens an approval-gated GitHub pull request (on `main`, not in v0.1.0).

Release binaries exist for Linux and macOS (x86-64 and ARM64) and for Windows
(x86-64). The recorded evaluations and the runs above were on x86-64 Linux.

## Planned

- Local preview and health checks in rootless Podman or Docker.
- Optional local inference through Ollama, with bounded repair attempts.
- The `launchguard ship` guided flow and a Tauri desktop app.

Direct infrastructure provisioning, Kubernetes, Terraform, arbitrary
monorepos, and guaranteed execution of deliberately hostile code are not v1
features.

## Planned architecture

```mermaid
flowchart LR
    UI[Tauri desktop] --> Engine[Rust engine]
    CLI[CLI] --> Engine
    Engine --> Detect[Project detector]
    Engine --> Policy[Policy engine]
    Engine --> Scan[Scanner adapters]
    Engine --> AI[Local AI adapter]
    Policy --> Runtime[OCI runtime adapter]
    Runtime --> Linux[Rootless Podman]
    Runtime --> VM[Podman Machine]
    Engine --> Git[Temporary Git worktree]
    Git --> PR[Reviewed pull request]
```

The Rust engine is interface-agnostic. Tauri and the CLI consume the same
typed events and operations rather than implementing separate workflows.

## Quick start

On Linux and macOS, no toolchain is needed:

```bash
curl -fsSL https://raw.githubusercontent.com/bananatruck/launchguard/main/install.sh | sh
launchguard doctor
launchguard setup
launchguard audit ./path/to/project
```

The installer verifies the published SHA-256 before installing and refuses to
continue on a mismatch. Binaries are unsigned, so macOS and Windows may warn on
first run. On Windows, download the zip from the
[releases page](https://github.com/bananatruck/launchguard/releases). Read [`install.sh`](install.sh) before piping it to a shell — it is
deliberately short enough to audit.

The latest release, v0.1.0, has every command below except `pr`, which was added
later. To use `pr`, install the current `main` with Rust 1.97.1 or newer:

```bash
cargo install --locked --git https://github.com/bananatruck/launchguard launchguard-cli
```

### From source

Building requires Rust 1.97.1. The repository pins the toolchain and commits its
dependency lockfile. Trivy and OSV-Scanner are optional; a missing scanner
degrades coverage instead of failing the run.

```bash
cargo build --locked
cargo run --locked -- doctor
cargo run --locked -- setup
cargo run --locked -- audit ./path/to/project --format json
cargo run --locked -- audit ./path/to/project --scanner trivy --scanner osv-scanner
cargo run --locked -- audit https://github.com/owner/public-repository
cargo run --locked -- plan ./path/to/project --format markdown
cargo run --locked -- history
cargo run --locked -- status <run-id> --format markdown
cargo run --locked -- schema execution-plan
```

The `doctor` command probes this host and reports which delivery tracks it can
run. It never blocks, installs, or changes anything, and it succeeds even when
nothing is installed — a missing capability is an outcome to report, not a
reason to refuse work.

The `setup` command installs the scanners this host is missing, from versions
and SHA-256 digests compiled into the release. Verification happens before a
binary is made executable, a mismatch aborts and keeps nothing, and everything
lands in a private directory without needing elevation. A container runtime and
a model server are documented rather than installed, because both need
elevation or very large downloads.

The `audit` command:

- Accepts a local directory or root URL for a public GitHub repository.
- Detects React/Vite, Next.js, FastAPI, and Rust/Axum.
- Reports competing supported classifications as `needs_confirmation`.
- Runs the trusted scanners you select, without a shell and with bounded output.
- Normalizes findings into one schema with stable, scanner-neutral fingerprints.
- Keeps raw scanner reports in a private, content-addressed local store.
- Generates a content-addressed execution plan that requires approval.
- Scores readiness deterministically, with no model involved.
- Records the whole run in SQLite unless `--no-history` is used.
- Writes structured diagnostics to standard error, preserving JSON on standard
  output.

The `plan` command generates and prints a reviewed execution plan without
running scanners or project code.

The `pr` command plans a pull request adding that configuration, and opens it
only against an approved digest. Run it without `--approve` and nothing is
pushed and no credential is requested: it prints the branch, the exact
permissions it would need, the files it would add, and the full pull-request
body. Existing files are never overwritten. Publication is gated in three levels — a verified secret or critical
vulnerability is refused outright, incomplete evidence needs `--allow-unverified`
and records exactly what was skipped in the pull request, and a clean run
publishes. Local verification does not exist yet, so every run today is at least
a soft block and needs `--allow-unverified`. The branch derives from the deployment intent digest, so re-running
updates that pull request rather than opening another.

Set `LAUNCHGUARD_GITHUB_TOKEN` to publish. Device-flow sign-in is implemented
but needs a registered LaunchGuard OAuth application, which this release does
not ship.

The `target` command chooses where a project should go and generates its
deployment configuration — a provider manifest, and for server projects a
Dockerfile that runs as a non-root user. Run it without `--provider` to see the
candidates and their free-tier limits; LaunchGuard never selects a provider
silently. It contacts no provider, creates no cloud resource, requests no
credential, and writes nothing: the files are proposals for a reviewed pull
request. Environment variable values are never collected, so generated templates
contain names only, and names that look like credentials are separated out to be
set in the provider dashboard instead.

Set `LAUNCHGUARD_DATABASE` or pass `--database` to choose the history file, and
`LAUNCHGUARD_TRIVY` or `LAUNCHGUARD_OSV_SCANNER` to pin scanner executables.
Only environment variable names are collected; values from `.env` files are
never read.

See the [Phase 1](docs/PHASE_1.md) and [Phase 2](docs/PHASE_2.md)
implementation guides for detector contracts, scanner behavior, plan templates,
scoring, limits, and known limitations.

## What leaves your machine

LaunchGuard has no account, no server, and no telemetry. These steps use the
network:

| Step | Contacts | Sends |
| --- | --- | --- |
| `setup` | github.com | Requests for two pinned downloads |
| `--scanner trivy` | The registry that hosts Trivy's database (`mirror.gcr.io`) | Requests for the database |
| `--scanner osv-scanner` | The OSV service (`api.osv.dev`) | Names and versions of your dependencies |
| `audit`, `plan`, `target`, or `pr` on a GitHub URL | GitHub | The repository name |
| `pr` with `LAUNCHGUARD_GITHUB_TOKEN` set | GitHub | The token, and after approval the generated files |

`doctor` also checks for Ollama on `127.0.0.1`. An audit of a local folder
without a scanner contacts nothing. LaunchGuard runs Trivy with its usage
reporting and version check turned off. v0.1.0 did not.

## Autonomy boundary

| Operation | Automatic | Approval required |
| --- | --- | --- |
| Read-only detection and scanning | Yes | No |
| Generate a command plan | Yes | No |
| Execute commands in a restricted preview (planned) | After plan approval | Once per plan |
| Retry verified repairs (planned) | Up to three attempts | Covered by approved plan |
| Enable package-registry network access (planned) | No | Yes |
| Modify the original checkout | No | Yes |
| Push a branch or open a pull request | No | Yes |
| Read credentials or provision infrastructure | No | Always |

Publication is gated in three levels, so that missing evidence and confirmed
danger are never treated the same way.

![Publication gating: hard block, overridable soft block, and clear](docs/assets/gating.svg)

See the full [product specification](docs/SPECIFICATION.md) and
[security model](docs/SECURITY_MODEL.md).

## What “free” means

LaunchGuard is intended to have zero mandatory software, inference, API, or
hosting spend for local audit and preview. This does not include hardware,
electricity, domains, code-signing certificates, paid cloud resources, or
provider usage beyond free-tier limits.

Users supply their own provider accounts and credentials. A deployment adapter
must display cost and free-tier limitations; it may never label an unknown
provider operation as free.

The detailed contract is in
[System requirements and cost model](docs/SYSTEM_REQUIREMENTS.md).

## Documentation

- [Product specification](docs/SPECIFICATION.md)
- [Security model](docs/SECURITY_MODEL.md)
- [System requirements and cost model](docs/SYSTEM_REQUIREMENTS.md)
- [Roadmap](docs/ROADMAP.md)
- [Phase 1 implementation](docs/PHASE_1.md)
- [Phase 2 implementation](docs/PHASE_2.md)
- [Phase 3 design](docs/PHASE_3.md)
- [ProjectProfile v1 JSON Schema](schemas/project-profile-v1.schema.json)
- [Finding v1 JSON Schema](schemas/finding-v1.schema.json)
- [ExecutionPlan v1 JSON Schema](schemas/execution-plan-v1.schema.json)
- [ReadinessAssessment v1 JSON Schema](schemas/readiness-assessment-v1.schema.json)
- [Degradation v1 JSON Schema](schemas/degradation-v1.schema.json)
- [CapabilityReport v1 JSON Schema](schemas/capability-report-v1.schema.json)
- [ProvisionedTool v1 JSON Schema](schemas/provisioned-tool-v1.schema.json)
- [DeploymentIntent v1 JSON Schema](schemas/deployment-intent-v1.schema.json)
- [GeneratedFile v1 JSON Schema](schemas/generated-file-v1.schema.json)
- [PublicationDecision v1 JSON Schema](schemas/publication-decision-v1.schema.json)
- [PullRequestPlan v1 JSON Schema](schemas/pull-request-plan-v1.schema.json)
- [Contributing](CONTRIBUTING.md)

## Status

Phases 1 and 2 are complete. Their numbers come from a synthetic corpus that the
project wrote for itself, so they show that the rules work, not how well
LaunchGuard does on real repositories.

Phase 1 classified 40 of 40 supported fixtures correctly and failed closed on
all seven safety fixtures. See the
[Phase 1 evaluation report](docs/evaluation/phase-1.md).

Phase 2 produced a schema-valid execution plan for 40 of 40 supported fixtures
with Trivy 0.72.0 and OSV-Scanner 2.4.0 running for real, reproduced every plan
and assessment digest across repeated runs, and refused to plan an ambiguous
project. See the [Phase 2 evaluation report](docs/evaluation/phase-2.md) for
the environment, raw counts, smoke checks, the four defects that real scanner
runs exposed, and limitations.

Phase 3 published binaries, `doctor`, and `setup`. Phases 4 and 5 are partly
done: `target` and `pr` work, and validation on real projects is pending. See
the [roadmap](docs/ROADMAP.md).

The roadmap was reordered after Phase 2: the deployment path now precedes
isolated preview, because provider build systems compile from source, so local
execution verifies a deployment rather than being required to produce one.
Gating the whole product on the heaviest prerequisite would have made the
deterministic security work unreachable for most users.

No LaunchGuard release has yet executed a project command.

## License

LaunchGuard is licensed under the [MIT License](LICENSE). Third-party scanners,
rules, local models, container runtimes, and deployment providers retain their
own licenses and terms.

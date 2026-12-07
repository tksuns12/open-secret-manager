# Governance

This document defines how Open Secret Manager is governed, who holds key roles,
how technical and release decisions are made, and how the project handles
continuity.

## Governance model

Open Secret Manager currently uses a **single-maintainer governance model**
(benevolent maintainer). Technical proposals, security findings, and feature
discussions happen openly in
[GitHub Issues](https://github.com/tksuns12/open-secret-manager/issues),
Pull Requests, and Architecture Decision Records under
[`docs/adr/`](docs/adr/). When consensus is not reached, the project maintainer
makes the final decision, grounded in the repository's explicit security
boundaries ([`docs/threat-model.md`](docs/threat-model.md)) and format
compatibility contract ([`docs/formats.md`](docs/formats.md)).

## Roles and responsibilities

| Role | Current holder(s) | Responsibilities |
| --- | --- | --- |
| **Project Maintainer & Security Contact** | `@tksuns12` (see [`.github/CODEOWNERS`](.github/CODEOWNERS)) | Reviews and merges pull requests; triages issues; responds to private vulnerability reports per [`SECURITY.md`](SECURITY.md); builds, signs, and publishes releases (Desktop SLSA provenance + GitHub Immutable Releases, locally signed Android APKs, browser extension store packages); maintains CI, fuzzing, dependency policy, and security documentation; enforces [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md). |
| **Contributors** | Anyone opening issues, reviews, documentation improvements, tests, or pull requests | Follow [`CONTRIBUTING.md`](CONTRIBUTING.md), [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md), and the security boundaries in [`docs/threat-model.md`](docs/threat-model.md); include automated tests and regression/fuzz coverage for changes; certify contributions via DCO (`Signed-off-by`) under `GPL-3.0-only`. |
| **Security Reporters & Independent Reviewers** | External researchers and auditors | Report vulnerabilities privately via GitHub Security Advisories ([`SECURITY.md`](SECURITY.md)) and review against [`docs/review-packet.md`](docs/review-packet.md); receive public credit upon coordinated disclosure unless anonymity is requested. |

## Decision making and dispute resolution

1. **Routine changes** (bug fixes, test additions, dependency updates,
   documentation corrections) are proposed via Pull Request and must pass all
   required CI and CodeQL checks on `main`.
2. **Architectural or security-boundary changes** (vault/backup/wire formats,
   cryptographic primitives, IPC/autofill trust boundaries, or platform
   integrations) are documented in an ADR under [`docs/adr/`](docs/adr/) and
   accompanied by updates to [`docs/threat-model.md`](docs/threat-model.md) and
   [`docs/formats.md`](docs/formats.md) before merge.
3. **Disputes** are resolved publicly on the relevant GitHub Issue or Pull
   Request with written rationale. If disagreement persists, the Project
   Maintainer makes the final determination. Conduct issues are handled under
   [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md).

## Adding co-maintainers

As the project grows and external contributors build a track record of
sustained, high-quality contributions and security-boundary reviews, the
Project Maintainer may invite trusted contributors to become Co-Maintainers
with repository triage, code review, and release permissions, updating
[`.github/CODEOWNERS`](.github/CODEOWNERS) and this document accordingly.

## Continuity and succession

- **Open-source license:** All code is published under **`GPL-3.0-only`**
  ([`LICENSE`](LICENSE)), with reproducible build definitions
  ([`docs/release.md`](docs/release.md)) and no proprietary backend or hosted
  service dependency. Any community member can verify builds or fork and
  continue development immediately if needed.
- **Maintainer continuity:** Because the project currently has a single active
  maintainer, the project cannot yet claim a bus factor of 2 or more. The
  maintainer keeps an offline recovery/succession procedure for GitHub
  administration, browser store listings, and release signing material so
  control can be transferred cleanly rather than lost; adding a second active
  co-maintainer is tracked on [`ROADMAP.md`](ROADMAP.md).

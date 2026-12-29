# Releasing binaries

The release workflow resolves a `vMAJOR.MINOR.PATCH` tag (or prerelease tag) to
one commit and checks that its version matches `[workspace.package].version`.
Reusable CI and the cost ledger validate that exact commit before any build or
publication. Failed, cancelled or skipped prerequisite jobs block publication.

Every platform builds with `--locked` and the `dist` profile (`release` with fat
link-time optimization and one codegen unit), packages the binaries, configuration
templates and operating docs, then runs the extracted binaries' `--help` and
`--version`. The node also boots a fresh temporary devnet database, serves
`/info`, shuts down through its authenticated API, reopens the same database and
shuts down again. Devnet has no public seed peers; smoke peers and HTTP requests
use loopback, peer enrichment is disabled, and temporary credentials/state are
removed afterward. Linux glibc, Linux musl, macOS and Windows run this check on
their native runners. A smoke timeout fails the build and prevents upload.

The same build and smoke check runs without publishing on pull requests that
change how the binaries are built (`.cargo/`, `ergo-node`'s manifest or
allocator, the toolchain, `scripts/release.py`, the release workflows):
`.github/workflows/release-build.yml`. Run it by hand after changing a build
profile in the workspace `Cargo.toml`.

Each `ergo-<target>.tar.gz` archive (`.zip` on Windows) contains the node, wallet CLI and wallet daemon
at its root, `config/ergo-node.toml`, the commented example, a binary quickstart,
operator docs, `deploy/` examples and licenses. Internal `release-info.json`
(schema version 1) records the tag, workspace version, source SHA, target and
executable SHA-256s. Archive metadata uses the source commit timestamp, fixed
gzip header time, sorted members, normalized ownership and file modes. This
makes packaging repeatable for identical supplied binaries and support files;
it does not promise reproducible Rust builds.

Each matrix job uploads one archive and a private `receipt-<target>.json` after
both extracted programs pass help/version checks and the node smoke passes.
The publishing job requires exactly six distinct target receipts with matching
tag/version/SHA and successful smoke results. It checks actual archive sizes,
archive and executable hashes, required contents and internal release metadata,
rejecting duplicate names, unsafe members, missing targets and unexpected files.

Ten assets are published: the six combined archives, two `.deb` packages,
`release.json` and `SHA256SUMS`. There are no bare binaries, per-file `.sha256` sidecars or
per-target public manifests, and no transition files. Release-wide `release.json`
(schema version 1) has `tag`, `version`, `sha` and a `targets` map. Each target
entry gives `archive`, `size` in bytes, `sha256` and `executables` keyed by name
with internal `sha256` values. A `packages` map, keyed by Debian architecture,
gives the `file`, `target`, `size` and `sha256` of each `.deb`.
`SHA256SUMS` has nine rows: the archives, the packages and `release.json`, sorted by basename with exactly two spaces after each lowercase
hex digest and LF line endings. It never hashes itself. Manifest archive hashes
must match the checksum rows. See the [binary quickstart](release-quickstart.md)
for checking only the platform files you downloaded.

The publishing job uses the validated source commit and rejects a tag that
has moved or disappeared from origin. Files are uploaded to a draft, which is
published when it is complete; this also works with GitHub's immutable releases.
The last look at the tag comes after signing and uploading, right before the draft
becomes public. If the job stops there, the draft stays and nobody else sees it:
delete it by hand. Existing release downloads
are left intact; updaters using bare names must switch to the combined archive.
Reruns compare existing asset names, sizes and downloaded hashes before upload;
identical files are retained, missing files may be uploaded, and conflicting or
unexpected assets require a new tag or a maintainer recovery procedure.

`scripts/debian_package.py` writes each `.deb` from a validated archive and
compiles nothing; the files in `scripts/debian/` go into the package. It refuses
programs that need a glibc newer than 2.34, the version that the
[deployment guide](deployment.md#debian-and-ubuntu-package) promises. Before
publication, `scripts/smoke-packages.sh` starts the container image, the Compose
file and the `.deb` on both Linux architectures.

## Provenance

The publishing job attests every asset with GitHub's build provenance before it
creates the release, so nothing is published when signing fails. This needs no
secret and no setting. Only the publishing job and the last image job can request
the signing identity, and neither runs a build script or a third-party action.
Release builds use no shared cache. Provenance names the ref and commit that the
run started from, so a run that did not start from the release tag is refused.
Users check a file as shown in the [binary quickstart](release-quickstart.md).

## Container image

Image jobs run after the GitHub release exists, and only when the repository
variable `RELEASE_IMAGE` holds an image name in lower case, such as
`ghcr.io/arkadianet/ergo-node`. Without it they are skipped and the release is
complete. They package the released Linux binaries with `deploy/Dockerfile.release`
and push `VERSION-amd64` and `VERSION-arm64`, join both as `VERSION-index`, attest
that image, and only then give it the tag `VERSION`. There is no `latest` tag.

If a step fails, re-run the failed jobs; the release itself is not affected. Each
image job can be repeated, on its own or with the others:

- The last job takes the two images by the digests that the image jobs of this run
  recorded, not by their tags.
- `VERSION` is not there yet: the job signs the joined image and publishes it.
- `VERSION` already names the joined image: the job looks up its provenance. If it is
  there, the job ends well and changes nothing. If not, the job signs the image again,
  and fails when it cannot.
- Image jobs that run again keep the published image, because a new build always has
  another digest. First they check that it has the provenance of this release and
  holds its programs. So the last job signs only images that this run built or that
  were signed before.
- `VERSION` names another image, has no provenance when an image job runs again, holds
  other programs, or the registry gives no clear answer: the job stops, and `VERSION`
  stays as it is.
- The release tag no longer names the released commit: the job stops before it signs.

An image job that stops because of missing provenance found an image that somebody
tagged by hand, or GitHub did not answer. Try again first. If it stays that way, find
out where the image came from, delete that version of the package, and re-run the
failed jobs, which then build and sign a new image.

The registry itself does not protect a tag. Whoever may write to the package can
still change `VERSION` by hand, so users who need certainty pin the digest.

The jobs log in to `ghcr.io` with the workflow's own token; another registry
needs its own login step. After the first image, open the package's page
on GitHub and check under **Package settings** that it is public and connected to
this repository. The last job warns when the image cannot be read without an
account. Users verify an image with:

```sh
gh attestation verify oci://IMAGE@sha256:DIGEST --repo arkadianet/ergo \
  --signer-workflow arkadianet/ergo/.github/workflows/release.yml --source-ref refs/tags/vVERSION
```

## Repository settings

Archives, packages and provenance need no setting.

`arkadianet/ergo` has an active tag ruleset for `v*` (**Settings → Rules →
Rulesets**, "Release Tags") that blocks updates, deletions and force pushes, with
no exceptions. While it is active:

- Nobody, administrators included, can move or delete a release tag. A release
  and its provenance therefore keep naming the same commit.
- A wrong tag cannot be corrected. Raise the version and push a new tag.
- It does not limit who creates a tag. Everyone with write access can push a new
  `v*` tag, which starts a release.

The workflow's own checks of the tag stay, because an administrator can turn the
ruleset off and forks do not have it. These settings are optional:

| Setting on GitHub | Effect |
|---|---|
| **Settings → Secrets and variables → Actions → Variables**: `RELEASE_IMAGE` | Publishes the container image. |
| **Settings → General → Releases**: **Enable release immutability** | The files of later releases cannot be changed. A release with a missing file then needs a new tag. |

## Conformance

`scripts/santa.sh` grades a commit against the SANTA vectors, and CI runs it on
every pull request. The suite and its runner are pinned by commit in that script.
The runner grades six of the suite's seven tiers; it has no transaction tier yet.
To move a pin, change it, run the script, and commit the change alone.

The pinned suite expects the answers of Scala node 6.0.7. Where 6.0.9 answers in
another way, `test-vectors/santa/scala-6.0.9.json` names the entry, the reason and the
answer of 6.0.9. The check needs exactly that answer, and fails when a listed entry no
longer gives it. Once a pinned suite follows 6.0.9 itself, remove the list.

## Cutting a release

To cut a release, update the workspace version and changelog, merge the change,
and push its matching tag. A manual run has to start from that same tag, for example
`gh workflow run release.yml --ref v1.2.3 -f tag=v1.2.3`; it does not bypass
validation. Tool versions are in `rust-toolchain.toml` (stable compiler) and
`.github/ci-tools.toml` (auditors, nextest and the tested fuzz nightly).
Dependabot proposes Cargo and immutable GitHub Action pin updates. Review tool
version changes and rerun the gates before committing them.

Peers learn two versions in the handshake. The node's own release is part of the
default agent name (`ergo-rust/0.18.0`) and comes from
`[workspace.package].version`, so it needs no step of its own. The protocol
version is that of the newest Scala release whose new rules this node contains:
when a release adds the rules of a newer one, raise `Version::CURRENT` in
`ergo-p2p/src/handshake.rs` and the Scala version in the introduction of
[compatibility.md](compatibility.md). A test compares the two. Before raising it,
check what the new Scala release does with a peer's version.

Local helper validation requires Python 3.11 or later:

```sh
python3 scripts/ci-policy.py
python3 -m unittest discover -s scripts -p 'test_release*.py'
cargo build --locked --profile dist --bin ergo-node --bin ergo-wallet --bin ergo-walletd --features ergo-wallet/cli
python3 scripts/release.py package --target x86_64-unknown-linux-gnu \
  --binaries target/dist --output target/release-smoke
python3 scripts/release.py aggregate --input target/release-smoke \
  --output target/release-public --tag "v$(python3 -c 'import tomllib; print(tomllib.load(open("Cargo.toml", "rb"))["workspace"]["package"]["version"])')" \
  --sha "$(git rev-parse HEAD)" --test-target x86_64-unknown-linux-gnu
```

Use empty output directories. `aggregate` normally requires all six targets;
`--test-target` is an explicit local fixture option and is never used in the
publishing workflow. `verify-assets --input DIR --tag TAG --sha SHA` independently
checks the final inventory and manifest/checksum agreement.

Choose the matching supported target on macOS/Windows, including `.exe`
binaries. Debug binaries can be supplied for a quicker local smoke; production
archives always use release builds. These local checks exercise helper behavior
and booting on the current host. Cross-platform build, execution and GitHub
publication are verified by the release workflow, not inferred from a local
Linux result.

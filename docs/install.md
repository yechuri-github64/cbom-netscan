# Install and verify cbom-netscan

cbom-netscan is one static binary with nothing to install at run time.
This page shows how to check a release before you run it, how to install it
[on Windows](#on-windows), and how to run it with no network.

## Check a release

**From a release** (Linux, macOS, Windows; amd64 and arm64). Download the
archive for your platform and `checksums.txt` from the
[releases page](https://github.com/yechuri-github64/cbom-netscan/releases),
then verify them:

```sh
VERSION=X.Y.Z   # the release you downloaded, without the "v"
# The checksums file is signed with Sigstore keyless signing (cosign v3).
cosign verify-blob checksums.txt \
  --bundle checksums.txt.sigstore.json \
  --certificate-identity "https://github.com/yechuri-github64/cbom-netscan/.github/workflows/release.yml@refs/tags/v${VERSION}" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
sha256sum --ignore-missing -c checksums.txt
tar -xzf "cbom-netscan_${VERSION}_linux_amd64.tar.gz" cbom-netscan
```

Each archive has a CycloneDX SBOM next to it
(`cbom-netscan_${VERSION}_linux_amd64.tar.gz.sbom.json`). Every archive and SBOM
also has a SLSA build provenance attestation from the release workflow,
which the GitHub CLI checks. `gh attestation verify` calls the GitHub API, so
log in first with `gh auth login` (or set `GH_TOKEN`); logged out, it stops
with "please run: gh auth login".

```sh
gh attestation verify "cbom-netscan_${VERSION}_linux_amd64.tar.gz" \
  --repo yechuri-github64/cbom-netscan \
  --signer-workflow yechuri-github64/cbom-netscan/.github/workflows/release.yml
```

The archives are reproducible: rebuilding a release tag gives byte-identical
archives (static build with `-trimpath`, the Go toolchain `go.mod` names,
fixed file owner, and the commit time as every timestamp). The SBOMs and
`checksums.txt` are not: each SBOM records when it was generated and a
random serial number, and `checksums.txt` lists the SBOMs' hashes too. To check a
rebuild, compare the archives' own SHA-256 hashes, not two `checksums.txt`
files.

## On Windows

In PowerShell, in the folder with `checksums.txt` and the archive
(`windows_amd64`, or `windows_arm64` for an Arm processor):

```powershell
$version = "X.Y.Z"   # the release you downloaded, without the "v"
$zip = "cbom-netscan_${version}_windows_amd64.zip"
# This must print True: the archive has the hash that checksums.txt lists.
(Get-FileHash $zip).Hash -eq (Select-String -Path checksums.txt -Pattern "$zip$").Line.Split(" ")[0]
Expand-Archive $zip -DestinationPath cbom-netscan
.\cbom-netscan\cbom-netscan.exe version
```

`gh attestation verify` from above works in PowerShell too: write it on one
line, without the `\`, with the `.zip` as the file.

If a Windows 11 PC says "An Application Control policy has blocked this file",
Smart App Control does not know the program, which has no Windows code
signature. Run the Linux version on that PC instead, in WSL or in
[a container](#run-it-with-no-network).

## Run it with no network

cbom-netscan only reads the files you give it. To make sure of that on
your own machine, run it where there is no network at all.

**In a container** (Linux, or Docker Desktop on macOS and Windows), with
the downloaded Linux binary and the backup in the current directory:

```sh
mkdir -p out
docker run --rm --network none --read-only --user "$(id -u):$(id -g)" \
  -v "$PWD:/work:ro" -v "$PWD/out:/out" -w /work \
  debian@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e \
  ./cbom-netscan fortios backup.conf -o /out/backup.cdx.json
docker run --rm --network none --read-only --user "$(id -u):$(id -g)" \
  -v "$PWD/out:/out" -w /out \
  -v "$PWD/cbom-netscan:/usr/local/bin/cbom-netscan:ro" \
  debian@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e \
  cbom-netscan assess backup.cdx.json -o report.md
```

`--network none` leaves the container only a loopback interface,
`--read-only` keeps its file system read-only, and the backup is mounted
read-only. In PowerShell, end the lines with a backtick instead of `\` (or
put each command on one line), write `${PWD}` for `$PWD`, and leave out
`--user`.

**With `unshare`** on Linux, which runs the command in a new network
namespace whose only interface, loopback, is down:

```sh
unshare -rn ./cbom-netscan fortios backup.conf -o backup.cdx.json
```

If it says "Operation not permitted", your distribution restricts
unprivileged user namespaces; use the container instead.

**What CI checks.** Every CI run builds the binary as a release is built
(static, `-trimpath`), runs every subcommand on all test backups and golden
CBOMs under `strace`, and fails on any network system call
(`.github/scripts/no-network.sh`). It is made hard to pass by accident: a
control run first shows that strace catches a connection made by a child
process; every run must show its own start in the trace, and runs that
should succeed must exit 0 and write their output; and a subcommand that
the script does not run fails the check. The binary does contain Go's `net`
package, because `crypto/x509` imports it; the check shows that nothing
calls it on those inputs. It covers the Linux build only. You can run the
script yourself against a release binary on Linux:
`bash .github/scripts/no-network.sh ./cbom-netscan` in a clone, with
`strace` installed.

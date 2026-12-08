# Release SBOMs

Every artifact attached to a paccor release (the paccor zip, rpm and deb packages, the component class registry CLI
packages, and the plugin NuGet packages) comes with a CycloneDX 1.6 SBOM and a detached OpenPGP signature over it,
made with paccor's release key:

```
paccor-2.0.zip
paccor-2.0.zip.cdx.json        SBOM: the artifact's digest, its contents, and what they are made of
paccor-2.0.zip.cdx.json.asc    signature over the SBOM
```

The SBOM records the artifact's own SHA-384 on `metadata.component.hashes` and lists every file inside it as a
`type: file` component with its SHA-384. Zip-format archives (zip, jar, nupkg) are inventoried directly; rpm and deb
packages are inventoried from their extracted contents (`paccor:artifact:contents` says which). Symbolic links in an
extracted package, such as `/usr/bin/paccor`, are not files: they are recorded in `paccor:artifact:links` and compared
exactly, never followed. The demonstration workspace `pc_testgen` is never part of a distribution.

## What the contents are made of

The SBOM also records the components the artifact is made of and the dependency graph between them. It builds them
from the dependency information shipped inside the artifact, linking to it rather than copying it:

| Inside the artifact | What it describes | In the release SBOM |
| --- | --- | --- |
| `lib/paccor.cdx.json` | paccor's Java runtime: the paccor jar and every library in `lib/`, with purls, hashes, licenses and the dependency graph. The CycloneDX Gradle plugin writes it from the runtime classpath (`./gradlew cyclonedxDirectBom`). | A linked component |
| `scripts/TOOL.cdx.json` | A single-file component class registry CLI (`PcieCli`, `SmbiosCli`, `StorageCli`, and `.exe` on Windows): its digest and the NuGet packages bundled in it, including the .NET runtime pack, from the `.deps.json` it was bundled with. Gradle writes it beside each published tool (`dotnetSbom*` tasks). | A linked component |
| `plugins/NAME/plugin.cdx.json` | A plugin bundle (see [Plugin Bundles](plugin-bundles.md)). | A linked component |
| `*.deps.json` | A framework-dependent .NET application or library: the NuGet packages it loads. | One component per package |

A linked component carries a CycloneDX BOM-Link (`urn:cdx:serial/version`) to the SBOM inside the artifact, that file's
SHA-384, and its path (`paccor:sbom:bom-path`); the files that SBOM describes are nested under it. An SBOM named after a
file (`X.cdx.json` beside `X`) describes that file; any other describes its directory tree.

### Coverage

Every code file in the artifact (assemblies, native libraries, Java archives, scripts, `.deps.json`,
`.runtimeconfig.json`) must be accounted for: listed by a linked SBOM or a `.deps.json`, matched by digest to a component
of a linked SBOM, or declared the artifact's own with `--first-party` patterns (recorded in `paccor:sbom:first-party`).
The paccor release declares only paccor's own code: `bin/*`, `lib/paccor-*.jar`, `scripts/*.sh` and
`scripts/windows/*.ps1`. Code accounted for by none of these has unknown provenance: the file is marked
`paccor:sbom:unknown` = `producer`, the dependency graph's composition is `incomplete`, and with `--require-complete`,
which every release uses, generation fails. A recipient can therefore rely on the SBOM to say whether a component is
present.

Files without an extension (such as `bin/paccor` and the Linux CLIs) are not recognized as code by name; they are still
inventoried and hashed, and the release describes each of them through its linked SBOM or the first-party patterns.

## Checking a download

Import paccor's public key into a trust directory (it is attached to every release as `paccor-public-key.asc`), then:

```bash
paccor-dist-sbom verify --artifact paccor-2.0.zip --trust trusted-keys
dpkg-deb -x paccor_2.0_all.deb deb-contents
paccor-dist-sbom verify --artifact paccor_2.0_all.deb --contents deb-contents --trust trusted-keys
```

`verify` checks the signature before reading the SBOM, then the artifact's digest, then every file of its contents (no
file may be missing, added or changed), the symbolic links of an extracted package, and each link to an SBOM inside the
artifact (it must carry that file's digest and name its serial number and version). `gpg --verify
paccor-2.0.zip.cdx.json.asc paccor-2.0.zip.cdx.json` checks the signature alone. The signing key must be RSA of at
least 2048 bits, ECDSA on a NIST or Brainpool curve, or EdDSA.

## How releases make them

The release workflows run `.github/scripts/dist-sboms.sh` once the artifacts are final (after rpm and deb packages are
signed, since signing changes them). For each artifact it generates the SBOM with `paccor-dist-sbom` (package
`paccor.DistSbom`) with `--require-complete`, signs it, verifies it, and finally runs `paccor-dist-sbom check`, which
fails the release if any artifact is left without a signed SBOM. rpm and deb packages are named from their package
metadata, with `pkg:rpm` and `pkg:deb` purls; NuGet packages from their `.nuspec`, with `pkg:nuget` purls; archives from
the release (`pkg:github` purls), or for the component class registry CLIs from the archive name
(`NAME-VERSION-RUNTIME.zip`, `pkg:generic` purls). `generate` refuses to replace an SBOM that is already signed unless
`--replace-signed` is given. The tool shares its verification code with the plugin manager (see
[Plugin Bundles](plugin-bundles.md)).

Generating again over an SBOM for the same artifact (same name, version and digest), for example to correct it, keeps
its serial number and raises its `version`; a rebuilt artifact gets a new SBOM.

## SBOM minimum elements

paccor's SBOMs carry each element of the
[2026 Minimum Elements for a Software Bill of Materials](https://media.defense.gov/2026/Jul/29/2003971159/-1/-1/1/CSI_2026_cisa_sbom_minimum_elements_508c.PDF)
(CISA, NSA and partners, July 29, 2026):

| Element | Where it is |
| --- | --- |
| SBOM Author | `metadata.manufacturer`: the organization that created the SBOM (`--author`, by default the producer) |
| SBOM Author Signature | The detached OpenPGP signature `*.cdx.json.asc`, from an approved key algorithm |
| SBOM Data Format Name and Version | `bomFormat` `CycloneDX`, `specVersion` `1.6` |
| SBOM Generation Context | `metadata.lifecycles`: `post-build` (paccor inventories built output); `build` for the Java runtime SBOM |
| SBOM Timestamp | `metadata.timestamp` (RFC 3339 in UTC, which RFC 9557 extends) |
| SBOM Tool Name and Version | `metadata.tools.components` (`paccor-dist-sbom`, `paccor-plugin-sbom` or `cyclonedx-gradle-plugin`, with version) |
| SBOM Version | `serialNumber` (RFC 9562 UUID) and `version`, raised when the SBOM of the same artifact is revised |
| Component Producer | `manufacturer` on each component (`--producer`, by default the supplier; for NuGet packages, the `.nuspec` authors; for Maven libraries, the group in the purl) |
| Component Name and Version | `name` and `version` on each component |
| Component Identifiers | `purl` on each component |
| Component Hash Value and Algorithm | `hashes` on each component and file (SHA-384; SHA-512 for NuGet packages) |
| Component License | `licenses` on each component: SPDX expressions, or where the terms are when there is no identifier |
| Component Dependency Relationship | `dependencies`, and linked SBOMs for the components they describe |
| Coverage | Every file inventoried; every code file accounted for (see [Coverage](#coverage)); `compositions` state completeness |
| Explicitly Identifying Unknown Information | `paccor:sbom:unknown` on a component or file lists what is unknown (for example `license`, or `producer` for code of unknown provenance). paccor withholds nothing. |
| Frequency, Distribution and Delivery | A new SBOM for every build and release, delivered beside the artifact and inside it |
| Machine-Processable Data | CycloneDX 1.6 JSON |

Packages bring their own metadata: a NuGet package whose `.nuspec` lists people rather than an organization as authors
is recorded as it is, and a package without a `.nuspec` in the NuGet global packages folder is recorded with its
producer and license unknown.

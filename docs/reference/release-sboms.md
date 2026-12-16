# Release SBOMs

Every artifact attached to a paccor release comes with a CycloneDX 1.6 SBOM and a detached OpenPGP signature over it,
made with paccor's release key:

```
paccor.2.0r20.linux-x64.zip
paccor.2.0r20.linux-x64.zip.cdx.json        SBOM: the artifact's digest, its contents, and what they are made of
paccor.2.0r20.linux-x64.zip.cdx.json.asc    signature over the SBOM
```

The artifacts also carry SBOMs inside them, for the parts built by other toolchains (the Java runtime, the .NET
component class registry CLIs and the plugin bundles). The release SBOM links to each of them, so a recipient can follow
the whole tree from one signed document.

This page covers what is produced and checked today, which standards each part follows, what paccor adds on top of
them and why, how the SBOMs meet the [2026 Minimum Elements for a Software Bill of Materials](#sbom-minimum-elements),
and how to check all of it yourself.

## What a release produces

| Workflow | Artifacts | SBOMs inside the artifacts |
| --- | --- | --- |
| `release.yml` (on publishing a release) | `paccor.VERSION.linux-x64.zip`, `paccor.VERSION.win-x64.zip`, `paccor-VERSION-1.x86_64.rpm`, `paccor_VERSION-1_amd64.deb` | `lib/paccor.cdx.json` (the Java runtime) and one per CLI: `scripts/PcieCli.cdx.json`, `SmbiosCli.cdx.json`, `StorageCli.cdx.json` (`PcieCli.exe.cdx.json` and so on, on Windows) |
| `release-ccr.yml` (called by `release.yml` for each new CLI version) | Each component class registry CLI as `NAME-VERSION-RUNTIME.zip`, rpm and deb | The CLI's own SBOM beside it, as in the paccor distributions |
| `release-plugins.yml` (called by `release.yml` for each new plugin version) | The `paccor.paccor_scripts`, `paccor.pcie`, `paccor.smbios` and `paccor.storage` NuGet packages, the supporting libraries they depend on (`paccor.pcie.pcielib`, `paccor.pcie.pciewincfgmgr`, `paccor.storage.storagelib`, `.storageata`, `.storagenvme` and `.storagescsi`), and their symbol packages | `content/plugin/NAME/plugin.cdx.json` and its signature (see [Plugin Bundles](plugin-bundles.md)) |
| `release-libraries.yml` (called by `release.yml` when a library version is new) | The `paccor.HardwareManifestPlugin`, `paccor.HardwareManifestPluginManager` and `paccor.DirectorySbom` NuGet packages and their symbol packages, and the `paccor.DistSbom` and `paccor.PluginSbom` tool packages | None. A tool package carries its `.deps.json`; a library package carries no dependency information, so its release SBOM takes it from the build (see [Library packages](#library-packages)) |

Each workflow checks its own output before anything is published:

- The SBOMs inside the distributions are written during the Gradle build. `verifyDistributionPackages` and
  `verifyCcrCliPackages` check that every package holds exactly the expected files, the SBOMs included.
- `.github/scripts/dist-sboms.sh` generates each release SBOM with `--require-complete`, so a release fails if any
  code in it is of unknown provenance (see [Coverage](#coverage)). It signs the SBOM and verifies the signature,
  digest, contents and links as a recipient would. Last, `paccor-dist-sbom check` fails if any artifact is left
  without a signed SBOM.
- `release-plugins.yml` signs each bundle's `plugin.cdx.json` and checks it with `paccor-plugin-sbom verify` before
  packing. That is the same verification the plugin manager runs when it loads the plugin.

The tar archive Gradle builds (`distTar`) is not a release asset.

`release.yml` builds a CLI, plugin or library only when its version is not yet on nuget.org or attached to an earlier
release, and attaches only those versions; the release description lists the newest version of everything (see
[Releasing](../setup/releasing.md)). The component workflows can also run on their own. They take a `tag` input, so a
corrected workflow on `main` can build an earlier tag's code and attach the packages to that tag's release.

Nothing is pushed to Maven Central or NuGet by these workflows. The Publish workflow (`publish.yml`) pushes the NuGet
packages attached to the release, after verifying each against its signed SBOM, and the Maven Central bundle the release
build made.

## How the SBOMs fit together

```mermaid
flowchart LR
    R["paccor.2.0r20.linux-x64.zip.cdx.json<br/>(signed)"]
    J["lib/paccor.cdx.json<br/>Java runtime, from Gradle"]
    C["scripts/PcieCli.cdx.json<br/>and the other CLIs"]
    L["Maven libraries<br/>BouncyCastle, Jackson, picocli, ..."]
    N["NuGet packages<br/>including the .NET runtime pack"]
    R -- "BOM-Link + SHA-384" --> J
    R -- "BOM-Link + SHA-384" --> C
    J -- "components, dependencies" --> L
    C -- "components, dependencies" --> N
```

The release SBOM names each inner SBOM by its serial number and version (a CycloneDX BOM-Link) and records that file's
SHA-384. The signature covers the release SBOM, and through those digests every SBOM it links to.

## What an SBOM records

A release SBOM, shortened (the digests are cut):

```json
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "serialNumber": "urn:uuid:22aeb49a-3840-40cf-b077-4055c3a79d05",
  "version": 1,
  "metadata": {
    "timestamp": "2026-12-10T01:24:31Z",
    "lifecycles": [{ "phase": "post-build" }],
    "tools": { "components": [{ "type": "application", "name": "paccor-dist-sbom", "version": "0.5.0+229534f..." }] },
    "manufacturer": { "name": "NSA Cybersecurity Directorate" },
    "supplier": { "name": "NSA Cybersecurity Directorate" },
    "component": {
      "type": "application",
      "bom-ref": "pkg:github/nsacyber/paccor@2.0r20",
      "manufacturer": { "name": "NSA Cybersecurity Directorate" },
      "name": "paccor",
      "version": "2.0r20",
      "hashes": [{ "alg": "SHA-384", "content": "067db98a..." }],
      "licenses": [{ "expression": "Apache-2.0" }],
      "purl": "pkg:github/nsacyber/paccor@2.0r20",
      "properties": [
        { "name": "paccor:artifact:contents", "value": "archive" },
        { "name": "paccor:sbom:first-party", "value": "**/bin/*,**/lib/paccor-*.jar,**/scripts/*.sh,**/scripts/windows/*.ps1" }
      ]
    }
  },
  "components": [
    { "type": "file", "name": "paccor-2.0r20/bin/paccor", "hashes": [{ "alg": "SHA-384", "content": "..." }] },
    {
      "type": "application",
      "bom-ref": "pkg:maven/io.github.nsacyber.paccor/paccor@2.0r20",
      "name": "paccor",
      "version": "2.0r20",
      "manufacturer": { "name": "NSA Cybersecurity Directorate" },
      "purl": "pkg:maven/io.github.nsacyber.paccor/paccor@2.0r20",
      "hashes": [{ "alg": "SHA-384", "content": "2f4049d5..." }],
      "licenses": [{ "expression": "Apache-2.0" }],
      "externalReferences": [{
        "type": "bom",
        "url": "urn:cdx:eb6e9a63-8fe4-4c98-97b6-2477a3fa3946/1",
        "comment": "SBOM of this component, at paccor-2.0r20/lib/paccor.cdx.json",
        "hashes": [{ "alg": "SHA-384", "content": "f3d6572b..." }]
      }],
      "properties": [{ "name": "paccor:sbom:bom-path", "value": "paccor-2.0r20/lib/paccor.cdx.json" }],
      "components": [
        { "type": "file", "name": "paccor-2.0r20/lib/paccor-2.0r20.jar", "hashes": [{ "alg": "SHA-384", "content": "2f4049d5..." }] }
      ]
    }
  ],
  "dependencies": [
    { "ref": "pkg:github/nsacyber/paccor@2.0r20", "dependsOn": ["pkg:maven/io.github.nsacyber.paccor/paccor@2.0r20", "..."] }
  ],
  "compositions": [
    { "aggregate": "complete", "assemblies": ["pkg:github/nsacyber/paccor@2.0r20"] },
    { "aggregate": "complete", "dependencies": ["pkg:github/nsacyber/paccor@2.0r20"] }
  ]
}
```

- **`metadata.component`** is the artifact: its name, version, purl, license, producer and its own SHA-384.
- **`components`** lists every file in the artifact as a `type: file` component with its SHA-384; the `name` is the
  file's path.
    - Zip-format archives (zip, jar, nupkg) are read directly.
    - rpm and deb packages are read from their extracted contents. `paccor:artifact:contents` says which was done.
    - Symbolic links in an extracted package, such as `/usr/bin/paccor`, are recorded in `paccor:artifact:links` and
      compared exactly. They are never followed.
- **Linked components** stand for the parts described by an SBOM inside the artifact. The files that SBOM describes
  are nested under the component, so the inventory reads as an assembly.
- **`dependencies`** gives the graph: the artifact depends on its linked components and packages. Each linked SBOM
  carries the graph below that point.
- **`compositions`** states whether the file inventory (`assemblies`) and the dependency graph (`dependencies`) are
  complete.

### What the contents are made of

The components come from the dependency information shipped inside the artifact. paccor links to it rather than
copying it:

| Inside the artifact | What it describes | In the release SBOM |
| --- | --- | --- |
| `lib/paccor.cdx.json` | paccor's Java runtime: the paccor jar and every library in `lib/`, with purls, hashes, licenses and the dependency graph. The CycloneDX Gradle plugin writes it from the runtime classpath (`./gradlew cyclonedxDirectBom`). | A linked component |
| `TOOL.cdx.json` beside a CLI | A single-file component class registry CLI (`PcieCli`, `SmbiosCli`, `StorageCli`). It records the CLI's digest and the NuGet packages bundled in it, including the .NET runtime pack, read from the `.deps.json` it was bundled with. Gradle writes it beside each published tool (the `dotnetSbom*` tasks). | A linked component |
| `content/plugin/NAME/plugin.cdx.json` | A plugin bundle, in a plugin package (see [Plugin Bundles](plugin-bundles.md)). | A linked component |
| `*.deps.json` | A framework-dependent .NET application or library: the NuGet packages it loads. | One component per package |

An SBOM named after a file (`X.cdx.json` beside `X`) describes that file; any other SBOM describes its directory tree.

### Library packages

A library's NuGet package holds the library's assemblies and a `.nuspec` naming the packages it depends on, but no
`.deps.json`. Its release SBOM therefore reads the `.deps.json` the library was built with: the release workflow lists
the library projects in `SBOM_PROJECTS`, and `dist-sboms.sh` asks MSBuild for each one's package ID and output. That file records the exact package versions the library was built and tested against,
which are the minimum versions in the `.nuspec`. A consumer may resolve newer versions, and the consumer's own SBOM
shows those.

A library built with a project reference, such as the plugin manager with the plugin interface and the SBOM library,
or `paccor.storage.storagenvme` with the PCIe and storage libraries, ships that project as a separate package: `dotnet pack` turns the reference into a `.nuspec` dependency. The
`.deps.json` lists such a project under its package ID, so a project the `.nuspec` depends on becomes its own
`pkg:nuget` component, with its own dependencies under it. Its digest, producer and license are read from its `.nupkg`
in the same release directory, since the libraries are released together. A project the package does not depend on
is part of the package.

The library's own assemblies (`lib/**/*.dll`) and the tools' `.deps.json` and `.runtimeconfig.json` are declared
first-party.

### Coverage

Every code file in the artifact must be accounted for. Code here means assemblies, native libraries, Java archives,
scripts, `.deps.json` and `.runtimeconfig.json`. A code file is accounted for when:

- a linked SBOM or a `.deps.json` lists it,
- its digest matches a component of a linked SBOM, or
- a `--first-party` pattern declares it the artifact's own (the patterns are recorded in `paccor:sbom:first-party`).

The paccor release declares only paccor's own code as first-party: `bin/*`, `lib/paccor-*.jar`, `scripts/*.sh` and
`scripts/windows/*.ps1`. Code accounted for by none of these has unknown provenance, and three things follow:

- the file is marked `paccor:sbom:unknown` = `producer`;
- the dependency graph's composition is `incomplete`;
- with `--require-complete`, which every release uses, generation fails.

A recipient can therefore rely on the SBOM to say whether a component is present.

Files without an extension (such as `bin/paccor` and the Linux CLIs) are not recognized as code by name. They are still
inventoried and hashed, and the release describes each of them through its linked SBOM or a first-party pattern.

## Standards used

| Standard | What paccor uses it for |
| --- | --- |
| [CycloneDX 1.6](https://cyclonedx.org/docs/1.6/json/), published as [ECMA-424](https://ecma-international.org/publications-and-standards/standards/ecma-424/) 1st edition (June 2024) | The SBOM format. Every field paccor writes is a CycloneDX 1.6 field, and additions use CycloneDX `properties` (see [paccor extensions](#paccor-extensions-and-why)). Each SBOM validates against the [1.6 JSON schema](https://cyclonedx.org/schema/bom-1.6.schema.json). |
| [CycloneDX BOM-Link](https://cyclonedx.org/capabilities/bomlink/), the IANA-registered URN namespace [`cdx`](https://www.iana.org/assignments/urn-formal/cdx) | Links from the release SBOM to the SBOMs inside the artifact: `urn:cdx:SERIAL/VERSION`, in an external reference of type `bom`. |
| [Package URL](https://github.com/package-url/purl-spec) ([ECMA-427](https://ecma-international.org/publications-and-standards/standards/ecma-427/)) | Component identifiers. `pkg:maven` is for Java libraries, `pkg:nuget` for NuGet packages, `pkg:rpm` and `pkg:deb` for packages, `pkg:github` for release archives, and `pkg:generic` for the component class registry CLIs. |
| [SPDX License List](https://spdx.org/licenses/) and SPDX license expressions | `licenses[].expression` (or `license.id`, from the Gradle plugin). Where there is no identifier, a license `name` and `url` say where the terms are. |
| [RFC 9562](https://www.rfc-editor.org/rfc/rfc9562) | `serialNumber`, a random (version 4) UUID as a `urn:uuid:` URN. CycloneDX 1.6 still cites RFC 4122, which RFC 9562 replaced. |
| [RFC 3339](https://www.rfc-editor.org/rfc/rfc3339) / [RFC 9557](https://www.rfc-editor.org/rfc/rfc9557) | `metadata.timestamp`, in UTC. RFC 9557 extends RFC 3339 with optional suffixes, so a plain RFC 3339 time is also valid RFC 9557. |
| [FIPS 180-4](https://csrc.nist.gov/pubs/fips/180-4/upd1/final) | SHA-384 for every file and artifact, and SHA-512 for NuGet packages. CycloneDX's `SHA-384` and `SHA-512` are the IANA Hash Function Textual Names `sha-384` and `sha-512`. |
| [OpenPGP, RFC 9580](https://www.rfc-editor.org/rfc/rfc9580) | The detached signature `*.cdx.json.asc` over the SBOM's exact bytes, made with `gpg --detach-sign --armor --digest-algo SHA512`. |
| [FIPS 186-5](https://csrc.nist.gov/pubs/fips/186-5/final) | The signature algorithms of the release key (RSA) and of keys accepted on verification: RSA, ECDSA and EdDSA. ECDSA on the Brainpool curves is accepted as well (see [Signature algorithms](#signature-algorithms)). |
| [NuGet `.nuspec`](https://learn.microsoft.com/nuget/reference/nuspec) and the .NET `.deps.json` | Each package's producer (`authors`) and license come from its `.nuspec`. The packages, their versions and digests, and the dependency graph come from the `.deps.json`. |

The CycloneDX fields paccor fills, and what the 1.6 schema says about them:

| Field | CycloneDX 1.6 says | paccor writes |
| --- | --- | --- |
| `metadata.manufacturer` | "The organization that created the BOM." | The SBOM author (`--author`; by default the supplier). |
| `metadata.component.manufacturer`, `components[].manufacturer` | "The organization that created the component." | The producer: `--producer` for paccor's own artifacts; a package's `.nuspec` authors for NuGet packages. |
| `metadata.lifecycles` | "Lifecycles communicate the stage(s) in which data in the BOM was captured." | `post-build` for SBOMs of built output, defined as "information obtained after a build process has completed and the resulting components(s) are available for further analysis". `build` for the Gradle SBOM, defined as "information obtained during a build process where component inventory is available for use". |
| `serialNumber`, `version` | The serial number is unique to a BOM. "Whenever an existing BOM is modified ... the version of the BOM SHOULD be incremented by 1." | A new serial number for each artifact. Generating again for the same artifact (same name, version and digest) keeps the serial number and raises `version`. |
| `components[].components` | "a hierarchical representation of component assemblies ... This is not a dependency tree." | The files that a linked component or package is made of. |
| `dependencies` | The dependency graph. | From linked SBOMs and `.deps.json` files. |
| `compositions` | "Compositions describe constituent parts ... and their completeness." `complete`: "No further relationships ... are known to exist." `incomplete`: "Additional relationships exist." `unknown`: "the completeness is inconclusive." | For the file inventory, `complete` unless files were excluded. For the dependency graph: `complete`; `incomplete` when code of unknown provenance is present; `unknown` when there was nothing to read the graph from. |
| `externalReferences[]` of type `bom` | "Bill of Materials (SBOM, OBOM, HBOM, SaaSBOM, etc)". The `url` "may also include formally registered URNs such as CycloneDX BOM-Link". | The BOM-Link of an inner SBOM, with that file's SHA-384. |

## paccor extensions and why

CycloneDX provides `properties` for data the standard has no field for: "Provides the ability to document properties
in a name-value store. This provides flexibility to include data not officially supported in the standard without
having to use additional namespaces or create extensions." Registering names in the
[CycloneDX Property Taxonomy](https://github.com/CycloneDX/cyclonedx-property-taxonomy) is optional, and the `cdx:`
namespace belongs to CycloneDX's own taxonomy. paccor's properties all start with `paccor:` and are not registered.
Tools that don't know them can ignore them; the SBOM is complete CycloneDX without them.

| Property | On | Value | Why it is needed |
| --- | --- | --- | --- |
| `paccor:sbom:unknown` | Any component or file | Comma-separated element names: `producer`, `license`, `hash` | The minimum elements ask the author to say explicitly when information is unknown. CycloneDX can mark relationships as unknown (`compositions`), but it has no marker for a single field, and leaving a field out says nothing. paccor never withholds information, so the only reason for a missing element is that it is unknown. |
| `paccor:sbom:bom-path` | A linked component | Path of the inner SBOM within the artifact | A BOM-Link names an SBOM by serial number and version but not where to find it. With the path, a verifier can open the file, check its digest and confirm its serial number and version. |
| `paccor:sbom:first-party` | `metadata.component` | The patterns given with `--first-party` | Records what the release declared as its own code, so the coverage decision can be repeated from the signed SBOM alone. |
| `paccor:sbom:exclude` | `metadata.component` | Patterns of files left out of the inventory | Plugin bundles may leave out files that change at run time, such as configuration. The list is signed, so only the publisher decides it, and it never covers code. When files are excluded, the inventory's composition is `incomplete`. |
| `paccor:artifact:contents` | `metadata.component` | `archive` or `extracted` | Says whether the inventory was read from the archive or from extracted package contents, so the verifier knows whether to extract the package first. |
| `paccor:artifact:links` | `metadata.component` | One `path -> target` per line | CycloneDX has no way to describe a symbolic link. Packages install links such as `/usr/bin/paccor`, and a changed link would redirect what runs, so links are recorded and compared exactly. |
| `paccor:plugin:*` | A plugin bundle's `metadata.component` | Name, entry assembly, entry type, interface version | What the plugin manager needs to load the plugin (see [Plugin Bundles](plugin-bundles.md#the-sbom)). |

Choices that are not properties:

- **A detached OpenPGP signature instead of an embedded one.** CycloneDX 1.6 can carry an enveloped JSON Signature
  Format (JSF) signature inside the document. paccor signs the exact bytes instead, which needs no JSON
  canonicalization, so `gpg` alone can check the signature. It uses the same release key that signs the rpm and deb
  packages. The minimum elements ask that signing "use existing software signing infrastructure, tools, and key
  management".
- **Signature algorithms.** Signatures are verified with whatever key you trust. Every signature algorithm
- BouncyCastle's OpenPGP support can verify is accepted. These are refused as too weak: 
- DSA, RSA under 2048 bits, and ECDSA on curves other than NIST P-256, P-384 and P-521 and
  Brainpool P256r1, P384r1 and P512r1. Post-quantum OpenPGP signatures
  ([RFC 9980](https://www.rfc-editor.org/rfc/rfc9980)) are not supported yet: they require version 6 keys, GnuPG
  cannot make them, and BouncyCastle, which verifies signatures here, cannot read them.
- **SHA-384 by default.** Files and artifacts are hashed with SHA-384. NuGet packages are recorded with the SHA-512 that
  NuGet itself records and nuget.org publishes, so the value can be compared with the package feed. The plugin manager
  accepts SHA-384, SHA-512, SHA3-384 and SHA3-512.
- **Runtime pack digests from the packages folder.** A `.deps.json` leaves the digest of the .NET runtime pack empty.
  The SBOM takes it instead from the `.nupkg.sha512` file that NuGet wrote when it extracted the pack into the global
  packages folder. That is the same value the `.deps.json` gives for other packages. If neither source has it, the
  hash is recorded as unknown.
- **Post-processing of the Gradle SBOM.** The CycloneDX Gradle plugin writes `lib/paccor.cdx.json`, and the build then
  adds what the plugin leaves out:
    - the lifecycle (`build`), and paccor's producer and license on `metadata.component`;
    - the paccor jar's SHA-256, SHA-384 and SHA-512 (the plugin hashes only libraries);
    - `compositions` of `complete`, since the plugin resolves the whole runtime classpath and fails on anything
      unresolved;
    - `paccor:sbom:unknown` on each library whose POM gives no producer, hash or license. Most Maven POMs name no
      organization the plugin can use, and a POM-only component such as `jackson-bom` has no artifact to hash.

    The build also removes the `project_path` qualifier the plugin adds to paccor's purl, so that the purl is the one
    paccor is published under.

## SBOM minimum elements

paccor's SBOMs carry each element of the
[2026 Minimum Elements for a Software Bill of Materials](https://media.defense.gov/2026/Jul/29/2003971159/-1/-1/1/CSI_2026_cisa_sbom_minimum_elements_508c.PDF)
(CISA, NSA and partners, July 29, 2026). The definitions are from the document's Appendix A and its practices section.
The last column says how to check each element; the commands are in [Checking the elements](#checking-the-elements).

| Element | Definition | Where it is | Check |
| --- | --- | --- | --- |
| SBOM Author | "The name of the entity that creates the SBOM data for the target component." | `metadata.manufacturer` | Report: Author |
| SBOM Author Signature | "A digital signature attributable to the SBOM author." | The detached OpenPGP signature `*.cdx.json.asc`, from an approved key algorithm | `paccor-dist-sbom verify` or `gpg --verify` |
| SBOM Data Format Name, Version | The name of the data format, and the version that format designates. | `bomFormat` `CycloneDX`, `specVersion` `1.6` | Report: Format; schema validation |
| SBOM Generation Context | "The relative software lifecycle phase and data available at the time the SBOM author generated the SBOM." | `metadata.lifecycles`: `post-build`; `build` for the Java runtime SBOM | Report: Context |
| SBOM Timestamp | "Record of the date and time of the most recent update to the SBOM data." | `metadata.timestamp` (RFC 3339, UTC) | Report: Timestamp |
| SBOM Tool Name, Version | The tool used to generate the SBOM, and its version. | `metadata.tools.components`: `paccor-dist-sbom`, `paccor-plugin-sbom` or `cyclonedx-gradle-plugin`, with its version (paccor's tools add the source commit) | Report: Tool |
| SBOM Version | Identifies a change in the SBOM from a previous version, or that it is the first. | `serialNumber` (RFC 9562 UUID) and `version`, which is raised when the SBOM of the same artifact is revised | Report: SBOM |
| Component Producer | "The name of an entity that creates, defines, and identifies components." | `manufacturer` on each component (for a Java library whose POM gives one, the `publisher`); otherwise `producer` in `paccor:sbom:unknown` | Components table; gap check |
| Component Name, Version | The name and version the producer gives the component. | `name` and `version` on each component | Components table; gap check |
| Component Identifiers | "Identifiers used to identify a component or serve as a look-up key for relevant databases." | `purl` on each component; files are identified by path and digest | Components table; gap check |
| Component Hash Value, Algorithm | The digest of the executable component artifact, and its algorithm, named as IANA names it. | `hashes` on each component and file (SHA-384, or SHA-512 for NuGet packages); otherwise `hash` in `paccor:sbom:unknown` | Components table; gap check; `verify` recomputes them |
| Component License | "The identifier(s) for the license(s) under which the software component is available." | `licenses`: SPDX expressions, or a name and URL where there is no identifier; otherwise `license` in `paccor:sbom:unknown` | Components table; gap check |
| Component Dependency Relationship | "The relationship between two components, where one component is necessary for the operation of the other." | `dependencies`, continued in each linked SBOM | `jq .dependencies`; `verify` checks each link |
| Coverage | All components, including transitive dependencies; linked SBOMs may be used. | Every file inventoried; every code file accounted for (see [Coverage](#coverage)); `compositions` state completeness | Report: Complete; `verify` |
| Explicitly Identifying Unknown Information | Say whether missing information is unknown or withheld. | `paccor:sbom:unknown` lists what is unknown. paccor withholds nothing. | Gap check |
| Accommodation of Updates | Correct errors promptly. | A corrected SBOM keeps its serial number and gets a higher `version` | Report: SBOM |
| Frequency | An SBOM for each version or update. | Every release workflow generates new SBOMs; none are reused from an earlier build | `paccor-dist-sbom check` |
| Distribution and Delivery | SBOMs available promptly to those who need them. | Attached to the release beside each artifact, and inside the artifact | The release assets |
| Machine-Processable Data | A widely used, non-deprecated format. | CycloneDX 1.6 JSON | Schema validation |

paccor records package metadata exactly as the package gives it:

- A NuGet package's producer is the `authors` text from its `.nuspec`, as written. When that names people rather than
  an organization, the SBOM shows those names, although the minimum elements ask for a single organization.
- A package without a `.nuspec` in the NuGet global packages folder is recorded with its producer and license unknown.

## Checking a download

### Trusting the release key

Every signature on a paccor release, SBOM and plugin bundle is made with this key:

```
Platform Certificate Creator by NSA Cybersecurity (National Security Agency Cybersecurity Directorate) <paccor@cyber.nsa.gov>
FD53 FC23 93BE 4D1B 88CC  B672 5F53 E80A 18F4 49AC   (RSA 4096, created 2023-07-08)
```

This fingerprint is also saved in the repo's `SECURITY.md`.

The public key is attached to every release, and published on multiple key servers. The fingerprint should be checked
before trusting the key:

```bash
gpg --show-keys paccor-public-key.asc        # shows the fingerprint without importing the key
# or fetch it by fingerprint:
gpg --keyserver hkps://keyserver.ubuntu.com --recv-keys FD53FC2393BE4D1B88CCB6725F53E80A18F449AC
```

`paccor-dist-sbom` and `paccor-plugin-sbom` trust the keys in the directory given with `--trust`, so copy the
checked key there:

```bash
mkdir trusted-keys && cp paccor-public-key.asc trusted-keys/
```

`gpg` warns that a key "is not certified with a trusted signature" until you certify it. Once you have checked the
fingerprint, certify the key in your own keyring. The certification stays local and is never exported. Certifying
needs a key of your own to sign with. Without one, `gpg --lsign-key` reports "Key not changed" and the warning stays.

```bash
gpg --import paccor-public-key.asc
gpg --quick-generate-key "Your Name <you@example.org>"      # only if you have no key of your own
gpg --lsign-key FD53FC2393BE4D1B88CCB6725F53E80A18F449AC
```

The checks below use `jq` and paccor's own SBOM tools. You can install `paccor-dist-sbom` as a .NET tool from the
`paccor.DistSbom` package, or run it from a paccor checkout with
`dotnet run --project dotnet/Sbom/DistSbom/DistSbom.csproj -c Release -- ...`. `paccor-plugin-sbom` comes the same way,
from `paccor.PluginSbom` or `dotnet/Sbom/PluginSbom/PluginSbom.csproj`.

### Signature, digest and contents

```bash
paccor-dist-sbom verify --artifact paccor.2.0r20.linux-x64.zip --trust trusted-keys

dpkg-deb -x paccor_2.0r20-1_amd64.deb deb-contents
paccor-dist-sbom verify --artifact paccor_2.0r20-1_amd64.deb --contents deb-contents --trust trusted-keys

mkdir rpm-contents && (cd rpm-contents && rpm2cpio ../paccor-2.0r20-1.x86_64.rpm | cpio -idm)
paccor-dist-sbom verify --artifact paccor-2.0r20-1.x86_64.rpm --contents rpm-contents --trust trusted-keys
```

`verify` works in this order:

1. It checks the signature before reading the SBOM, made with any key in the trust directory (see
   [Signature algorithms](#signature-algorithms)).
2. It checks the artifact's digest.
3. It checks every file of the contents: no file may be missing, added or changed.
4. For an extracted package, it checks the symbolic links.
5. It checks each link to an SBOM inside the artifact. The link must carry that file's digest and name its serial
   number and version.

### With gpg alone

The `.asc` file is a signature over the SBOM, not over the artifact. The artifact is covered by its digest, which the
signed SBOM records. Check the signature on the SBOM, then the artifact's SHA-384 against the SBOM:

```bash
gpg --verify paccor-2.0r20-1.x86_64.rpm.cdx.json.asc paccor-2.0r20-1.x86_64.rpm.cdx.json

a=paccor-2.0r20-1.x86_64.rpm
echo "$(jq -r '.metadata.component.hashes[] | select(.alg == "SHA-384") | .content' "$a.cdx.json")  $a" | sha384sum -c -
```

Giving `gpg --verify` the artifact instead of the SBOM reports a BAD signature, because the signature is not over those
bytes. Until the key is certified as described in [Trusting the release key](#trusting-the-release-key), `gpg` also
warns that it is not certified with a trusted signature. It will still report if the signature is good. This checks
the artifact as a whole.

`paccor-dist-sbom verify` also checks each file inside it and the SBOMs it links to.

The rpm and deb packages also have SBOMs signed with the same key. 

This will check the rpm's signature:

```bash 
rpm --import paccor-public-key.asc
rpm -K paccor-2.0r20-1.x86_64.rpm
```

For the deb file, `debsig-verify` can check the deb once a policy for the key is installed. 

NuGet packages are described as they were released on GitHub. nuget.org adds a repository signature
(`.signature.p7s`) to every package it hosts, so a copy downloaded from nuget.org has a different digest and one more
file. Check the copy from the GitHub release.

For a plugin package, verify the package, then the bundle inside it as the plugin manager would:

```bash
paccor-dist-sbom verify --artifact paccor.pcie.0.9.6.nupkg --trust trusted-keys
unzip -q paccor.pcie.0.9.6.nupkg -d pcie
paccor-plugin-sbom verify --bundle pcie/content/plugin/paccor.pcie --trust trusted-keys
```

### Format

Validate the SBOMs against the [CycloneDX 1.6 JSON schema](https://cyclonedx.org/schema/bom-1.6.schema.json). Any JSON
Schema validator will do, or the [CycloneDX CLI](https://github.com/CycloneDX/cyclonedx-cli):

```bash
cyclonedx validate --input-file paccor.2.0r20.linux-x64.zip.cdx.json --input-version v1_6 --fail-on-errors
```

### Checking the elements

**Report.** This prints the SBOM metadata elements:

```bash
jq -r '
  "Format:      \(.bomFormat) \(.specVersion)",
  "SBOM:        \(.serialNumber) version \(.version)",
  "Author:      \(.metadata.manufacturer.name)",
  "Timestamp:   \(.metadata.timestamp)",
  "Context:     \([.metadata.lifecycles[].phase] | join(", "))",
  "Tool:        \([.metadata.tools.components[] | "\(.name) \(.version)"] | join(", "))",
  "Complete:    \([.compositions[]? | "\(if .assemblies then "inventory" else "dependencies" end) \(.aggregate)"] | join(", "))"
' paccor.2.0r20.linux-x64.zip.cdx.json
```

```
Format:      CycloneDX 1.6
SBOM:        urn:uuid:22aeb49a-3840-40cf-b077-4055c3a79d05 version 1
Author:      NSA Cybersecurity Directorate
Timestamp:   2026-12-10T01:24:31Z
Context:     post-build
Tool:        paccor-dist-sbom 0.5.0+229534fd7c6e835cecf6df3cbf0b20b428634c51
Complete:    inventory complete, dependencies complete
```

**Components table.** This lists every component except files, with its name, version, producer, purl, hash
algorithms, licenses and anything unknown:

```bash
jq -r '([.metadata.component] + [.components[] | recurse(.components[]?)])[]
  | select(.type != "file")
  | [.name, .version, (.manufacturer.name // .publisher // "-"), .purl,
     ([.hashes[]?.alg] | join(",")),
     ([.licenses[]? | .expression // .license.id // .license.name] | join(",")),
     ([.properties[]? | select(.name == "paccor:sbom:unknown").value] | join(","))]
  | @tsv' paccor.2.0r20.linux-x64.zip.cdx.json | column -t -s $'\t'
```

**Gap check.** Save this as `gaps.jq`. For every component, it lists the component data elements that are neither
present nor declared unknown. `[]` means nothing is missing.

```jq
[([.metadata.component] + [.components[] | recurse(.components[]?)])[]
 | select(.type != "file")
 | ([.properties[]? | select(.name == "paccor:sbom:unknown").value | split(",")[]]) as $unknown
 | {name, missing: ([
     (if .manufacturer or .publisher then empty else "producer" end),
     (if .version then empty else "version" end),
     (if .purl then empty else "identifier" end),
     (if (.hashes // []) != [] then empty else "hash" end),
     (if (.licenses // []) != [] then empty else "license" end)
   ] - $unknown)}
 | select(.missing != [])]
```

Run it on the release SBOM and on every SBOM inside the artifact:

```bash
unzip -q paccor.2.0r20.linux-x64.zip -d contents
for f in paccor.2.0r20.linux-x64.zip.cdx.json $(find contents -name '*.cdx.json'); do
  echo "$f: $(jq -c -f gaps.jq "$f")"
done
```

```
paccor.2.0r20.linux-x64.zip.cdx.json: []
contents/paccor-2.0r20/scripts/StorageCli.cdx.json: []
contents/paccor-2.0r20/scripts/PcieCli.cdx.json: []
contents/paccor-2.0r20/scripts/SmbiosCli.cdx.json: []
contents/paccor-2.0r20/lib/paccor.cdx.json: []
```

**Dependencies.** `jq '.dependencies'` shows the graph. For a linked component, follow `paccor:sbom:bom-path` to the
inner SBOM and read its `dependencies`. `verify` has already checked that the inner SBOM's serial number, version and
digest match the link.

## How releases make them

The release workflows run `.github/scripts/dist-sboms.sh` once the artifacts are final. That is after the rpm and deb
packages are signed, since signing changes them. For each artifact the script:

1. generates the SBOM with `paccor-dist-sbom` (package `paccor.DistSbom`) using `--require-complete`;
2. signs it with the release key (`gpg --detach-sign --armor --digest-algo SHA512`);
3. verifies it as described in [Checking a download](#checking-a-download).

At the end, `paccor-dist-sbom check` fails the release if any artifact is left without a signed SBOM.

Names, versions and purls come from the artifact itself where it has them:

| Artifact | Name and version from | purl |
| --- | --- | --- |
| rpm, deb | Package metadata | `pkg:rpm/...` or `pkg:deb/...`, with `arch` |
| NuGet package | `.nuspec` (the license too) | `pkg:nuget/ID@VERSION` |
| paccor archive | The release tag | `pkg:github/OWNER/paccor@TAG` |
| CCR CLI archive | The file name, `NAME-VERSION-RUNTIME.zip` | `pkg:generic/NAME@VERSION?platform=RUNTIME` |

`generate` refuses to replace an SBOM that is already signed unless `--replace-signed` is given. Generating again over
an SBOM for the same artifact (same name, version and digest), for example to correct it, keeps its serial number and
raises its `version`. A rebuilt artifact gets a new SBOM. The tool shares its verification code with the plugin
manager (see [Plugin Bundles](plugin-bundles.md)).

The workflows configure `dist-sboms.sh` through these environment variables:

| Variable | Meaning | Default |
| --- | --- | --- |
| `SBOM_SUPPLIER` | Supplier, producer and SBOM author | `NSA Cybersecurity Directorate` |
| `SBOM_LICENSE` | SPDX license expression of the artifacts (NuGet packages use their `.nuspec`) | `Apache-2.0` |
| `SBOM_PURL` | purl of archives | `pkg:github/OWNER/REPO@VERSION` |
| `SBOM_FIRST_PARTY` | Patterns of code the artifacts provide themselves | None |
| `SBOM_NAME_FROM_FILE` | `true` to name archives from `NAME-VERSION-RUNTIME.zip` (the CCR release) | Not set |
| `SBOM_PROJECTS` | `.csproj` files of the library packages in the directory, built in Release, whose SBOMs take their dependency graph from the build (see [Library packages](#library-packages)) | None |

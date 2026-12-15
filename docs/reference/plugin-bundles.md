# Plugin Bundles and Signed SBOMs

Hardware manifest plugins (`IHardwareManifestPlugin`) run inside the program that loads them, such as the HIRS .NET
Provisioner, with that program's privileges. `HardwareManifestPluginManager` therefore loads a plugin only when it can
tell who published it and that its files are unchanged. There is no list of allowed plugins: anyone can write a plugin,
and the operator decides whose signing key to trust.

## Bundle layout

Each plugin is a directory under `plugins/`. Trusted public keys are in `trust/`, beside the host program:

```
plugins/
  paccor.pcie/
    Pcie.dll  Pcie.deps.json  PcieLib.dll  PcieWinCfgMgr.dll  ...
    plugin.cdx.json  plugin.cdx.json.asc
  paccor_scripts/
    paccor_scripts.dll  paccor_scripts.deps.json
    scripts/tcg_ccr.sh  scripts/smbios.sh  ...  scripts/windows/tcg_ccr.ps1  ...
    plugin.cdx.json  plugin.cdx.json.asc
trust/
  paccor-release.asc
```

- A bundle holds the plugin's own files, including private dependencies and any data or scripts it reads.
- It must **not** hold the assemblies the host shares with plugins: `HardwareManifestPlugin.dll`, `Google.Protobuf.dll`
  and `PlatformCertificate.Proto.dll`. The `PluginBundle` target leaves them out, and the loader takes them from the host
  in any case. Reference the contract as an ordinary package (`paccor.HardwareManifestPlugin`), without
  `<ExcludeAssets>runtime</ExcludeAssets>`: that setting drops the contract from the plugin's `.deps.json`, and with it
  from the SBOM.
- It holds no `.pdb` files. The `PluginBundle` target leaves them out; each plugin's symbols are in its `.snupkg`
  symbol package.
- `paccor_scripts` is an ordinary bundle with more files; the loader treats it like any other.

## The SBOM

`plugin.cdx.json` is a CycloneDX 1.6 JSON document:

- `metadata.component` describes the package: `type` `library`, `name`, `version`, optional `purl`, and these properties:

| Property | Meaning |
| --- | --- |
| `paccor:plugin:name` | The name the host requests; `IHardwareManifestPlugin.Name` must return it. |
| `paccor:plugin:entryAssembly` | The plugin's assembly, relative to the bundle, e.g. `Pcie.dll`. |
| `paccor:plugin:entryType` | The plugin's full type name, e.g. `Pcie.PcieHardwareManifestPlugin`. |
| `paccor:plugin:interfaceVersion` | The plugin interface version it was built against (informational). |

- `components` lists every file of the bundle (except the SBOM and its signature) as a `type: file` component whose
  `name` is the relative path with `/` separators, with `hashes`. paccor writes SHA-384. The loader accepts SHA-384,
  SHA-512, SHA3-384 and SHA3-512: for each file at least one of them must be computed and match, and every other digest
  given that the loader can compute (including SHA-256) must match too. MD5 and SHA-1 digests are ignored.
- `paccor:sbom:exclude` (optional, on `metadata.component`) lists comma-separated patterns of files the publisher leaves
  out because they change at run time, such as configuration an operator edits or output a tool writes beside itself.
  `*` matches within one path segment, `**` across segments, and a pattern without `/` matches a file name anywhere.
  Excluded files are not verified and `ReadVerifiedFile` does not return them. A pattern can never exclude code: if it
  matches an assembly, native library, Java archive, script, `.deps.json` or `.runtimeconfig.json`, generation and
  verification fail. The patterns are part of the signed SBOM, so only the publisher decides them.
- `metadata.supplier.name`, `serialNumber` (`urn:uuid:`), `version` and `metadata.timestamp` are required.

The generator also records what the [SBOM minimum elements](release-sboms.md#sbom-minimum-elements) ask for; the
loader does not depend on any of it:

- The SBOM author (`metadata.manufacturer`), the tool and its version (`metadata.tools`), the lifecycle phase
  (`metadata.lifecycles`, `post-build`), and on `metadata.component` the producer (`manufacturer`), the license (from
  the project's `PackageLicenseExpression`) and the entry assembly's digest.
- Each NuGet package the plugin's `.deps.json` names, as a `library` component with its purl, the package's SHA-512
  (from the `.deps.json`, or for runtime packs, which it leaves empty, the `.nupkg.sha512` NuGet wrote in the global
  packages folder), and the producer (authors) and license from its `.nuspec` in that folder. Package assemblies in the
  bundle are nested under their package; projects built with the plugin are part of the plugin itself. Packages the
  host provides (the plugin contract and its dependencies) are listed without files.
- `dependencies` (the graph from the `.deps.json`) and `compositions`, which state that the file inventory and the
  dependency graph are complete.
- `paccor:sbom:unknown` on a component lists the elements that are unknown (`producer`, `license` or `hash`), such
  as a package whose `.nuspec` gives no license. See [paccor extensions](release-sboms.md#paccor-extensions-and-why).

`plugin.cdx.json.asc` is a detached OpenPGP signature over the bytes of `plugin.cdx.json`. Any key in the trust
directory can sign, the publisher's own or a third party's. DSA keys, RSA keys under 2048 bits, and ECDSA keys
on curves other than NIST P-256, P-384 and P-521 and Brainpool P256r1,
P384r1 and P512r1 are refused as too weak. Post-quantum OpenPGP signatures
([RFC 9980](https://www.rfc-editor.org/rfc/rfc9980)) are not supported yet: GnuPG cannot make them yet.
And BouncyCastle, which verifies signatures here, cannot read them yet.

## What the loader checks

Under the `ENFORCED` policy, for each bundle:

1. The signature is checked against the keys in `trust/` **before** the SBOM is parsed. It must come from a trusted
   primary key, or from a signing subkey bound to one (binding signature plus the subkey's back-signature, in either
   subpacket area). A key is revoked only if a key file in `trust/` carries a valid revocation for it; there is no
   network lookup. Copies of one key in several files are joined, so a revocation added in a later export counts
   whatever the file order. Key expiry is
   reported by default and rejects when the key-expiry policy is `ENFORCED`.
2. The SBOM is parsed strictly.
3. A bundle that declares a name nobody requested is skipped before its files are hashed; none of its code runs.
4. The bundle's files must be exactly the SBOM's files (no extra file apart from declared exclusions, no missing file,
   no links), and each file's fresh digests must match.
5. If two bundles declare the same requested name, both are rejected.
6. The plugin is loaded from the bytes that were hashed, not from its path, so a file swapped after the check cannot
   run. Its dependencies resolve through its `.deps.json` and must be verified files. Native libraries load from their
   path and are re-hashed just before loading.
7. Only the declared entry type is constructed, and its `Name` must equal the declared name. The entry assembly must
   be one of the verified files (its path, including case, exactly as listed); otherwise the bundle is not verified.
8. `Initialize(IPluginContext)` gives the plugin its directory and a way to read its files: `ReadVerifiedFile` re-reads
   a file and returns it only if it still matches its verified digest.

| Policy | Behavior |
| --- | --- |
| `ENFORCED` | Only bundles that pass every check load. Loose DLLs directly in `plugins/` are ignored. |
| `INFORMATIONAL` | Every check runs; what `ENFORCED` would reject is logged and returned as findings, and the plugin still loads (from its checked bytes when the SBOM is readable). Loose DLLs load the old way, with a finding. |
| `IGNORED` | No verification. Bundles load through their SBOM's entry point if it is readable; loose DLLs load the old way. |

`LoadPlugins(PluginLoadOptions)` returns the loaded plugins with what produced them (version, supplier, signer
fingerprint, SBOM serial number and SHA-256, file digests) and, for each requested name that was not loaded, the
reasons. Whether a missing plugin is fatal is the caller's decision. The older `LoadPlugins(names, sbomExpected)` maps
`true` to `ENFORCED` and `false` to `IGNORED`.

!!! warning "What verification does not do"
    Verification proves who published a plugin and that its files are unchanged. It is not a sandbox: a trusted plugin
    runs with the host's privileges (root on Linux). `plugins/` and `trust/` must be writable only by the owner of the
    host program, or anyone who can write there can add a key or replace files between runs.

## Plugins that read their own files

A plugin loaded from bytes has an empty `Assembly.Location`. A plugin that ships extra files should keep the
`IPluginContext` from `Initialize` (`HardwareManifestPluginBase` keeps it in `Context`) and read them with
`Context.ReadVerifiedFile("relative/path")`.

`paccor_scripts` copies its `scripts/` directory through `ReadVerifiedFile` into a new private temporary directory for
every run, runs `tcg_ccr.sh` or `tcg_ccr.ps1` from there, and deletes it afterwards. The scripts bash or PowerShell
read later are therefore the bytes that were verified, and nothing is written into the bundle. The scripts are stopped,
with their whole process tree, after 10 minutes (`PACCOR_SCRIPTS_TIMEOUT_SECONDS` overrides this). A script failure
raises an exception that carries the script's stderr, such as a missing tool.

## Building and signing a bundle

paccor's plugins import `dotnet/PluginBundle.targets`:

```bash
dotnet msbuild dotnet/ComponentClassRegistry/Pcie/Pcie.csproj -restore -t:PluginBundle -p:Configuration=Release
gpg --armor --detach-sign --digest-algo SHA512 dotnet/ComponentClassRegistry/Pcie/bin/bundle/paccor.pcie/plugin.cdx.json
dotnet pack dotnet/ComponentClassRegistry/Pcie/Pcie.csproj -c Release --no-build
```

The package carries the bundle under `content/plugin/<name>/` and a `build/<PackageId>.targets` that copies it,
unchanged, to `plugins/<name>/` of the consuming program's build and publish output. Safeguards:

- A Release `dotnet pack` fails when the bundle is missing, its SBOM is not signed, or it no longer holds the assembly
  the build produced, unless `-p:AllowUnsignedPluginBundle=true` is given (development packages; these cases are then
  warnings, as they are for packages made by `GeneratePackageOnBuild`).
- `-t:PluginBundle` refuses to replace a bundle whose SBOM is already signed, unless
  `-p:ReplaceSignedPluginBundle=true` is given.
- A plugin project can set `PluginBundleExclude` (semicolon-separated patterns) to declare exclusions.

The `Release Plugin Bundles` workflow does all of this with paccor's release key.

Third-party plugins use the `paccor-plugin-sbom` tool (package `paccor.PluginSbom`) and their own key:

```bash
paccor-plugin-sbom generate --bundle out/plugins/example --name example.plugin \
    --entry-assembly Example.dll --entry-type Example.ExamplePlugin \
    --version 1.0.0 --supplier "Example Corp" --license MIT --purl pkg:nuget/Example.Plugin@1.0.0 \
    --exclude "config/*.json"
gpg --armor --detach-sign --digest-algo SHA512 out/plugins/example/plugin.cdx.json
paccor-plugin-sbom verify --bundle out/plugins/example --trust path/to/trusted-keys
```

`verify` runs the same verification code as the loader. The operator adds the publisher's public key to `trust/`.

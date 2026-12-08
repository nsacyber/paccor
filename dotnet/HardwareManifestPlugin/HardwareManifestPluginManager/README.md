# HardwareManifestPluginManager

[paccor](https://github.com/nsacyber/paccor) is a solution for creating the TCG Platform Certificate. The platform certificate enables traceability in the hardware supply chain of a computing device.

## Overview
[HardwareManifestPluginManager](https://github.com/nsacyber/paccor/tree/main/dotnet/HardwareManifestPlugin/HardwareManifestPluginManager) is intended to allow a program to utilize independent hardware evidence collectors via Hardware Manifest plugins. The [IHardwareManifestPlugin interface](https://www.nuget.org/packages/paccor.HardwareManifestPlugin) defines the interface used by the Provisioner to discover plugins.

## Plugin bundles and signed SBOMs
Plugins are loaded from bundles: one directory per plugin under `plugins/`, with a CycloneDX SBOM (`plugin.cdx.json`) listing every file and its digests, and a detached OpenPGP signature over it (`plugin.cdx.json.asc`). With `SbomPolicy.ENFORCED`, a plugin loads only if the signature comes from a key in `trust/` and every file matches the SBOM; the plugin is then loaded from the verified bytes. `INFORMATIONAL` reports what would be rejected and still loads; `IGNORED` skips verification. See the [Plugin Bundles](https://github.com/nsacyber/paccor/blob/main/docs/reference/plugin-bundles.md) documentation.

```csharp
PluginLoadResult result = HardwareManifestPluginManagerUtils.LoadPlugins(new PluginLoadOptions {
    Names = ["paccor.pcie", "paccor.smbios"],
    Policy = SbomPolicy.ENFORCED
});
foreach (MissingPlugin missing in result.Missing) { /* missing.Reasons */ }
```

## Related repositories
- [HIRS .NET Provisioner](https://github.com/nsacyber/hirs/)
- [paccor](https://github.com/nsacyber/paccor)
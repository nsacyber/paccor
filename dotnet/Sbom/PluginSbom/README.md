paccor is a popular solution for creating the TCG Platform Certificate. The platform certificate enables traceability in the hardware supply chain of a computing device.

`paccor-plugin-sbom` prepares a hardware manifest plugin bundle for the [plugin manager](https://www.nuget.org/packages/paccor.HardwareManifestPluginManager):

```
paccor-plugin-sbom generate --bundle out/plugins/example --name example.plugin --entry-assembly Example.dll \
    --entry-type Example.ExamplePlugin --version 1.0.0 --supplier "Example Corp" --license MIT \
    --purl pkg:nuget/Example.Plugin@1.0.0
gpg --armor --detach-sign --digest-algo SHA512 out/plugins/example/plugin.cdx.json
paccor-plugin-sbom verify --bundle out/plugins/example --trust path/to/trusted-keys
```

The SBOM lists every file with its digest, and the NuGet packages the bundle's `.deps.json` names, with their dependency graph and the producer and license from each package's `.nuspec`. `--exclude PATTERN` (repeatable) leaves files that change at run time, such as operator-edited configuration, out of the
SBOM; the patterns are recorded in the signed SBOM and may not match assemblies, libraries or scripts. `verify` runs
the same checks the plugin manager runs when SBOM verification is enforced.

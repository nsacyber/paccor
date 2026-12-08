using DirectorySbom;
using HardwareManifestPluginManager;
using SbomTools;

namespace PluginSbom;

/// <summary>
/// paccor-plugin-sbom: generate a plugin bundle's SBOM, or verify a bundle with the plugin manager's own checks.
/// Signing is done separately with gpg: <c>gpg --armor --detach-sign --digest-algo SHA512 plugin.cdx.json</c>.
/// </summary>
public static class Program {
    private const string Usage = """
        Usage:
          paccor-plugin-sbom generate --bundle DIR --name NAME --entry-assembly FILE --entry-type TYPE
                                      --version VERSION --supplier SUPPLIER [--producer NAME] [--author NAME]
                                      [--license SPDX-EXPRESSION] [--purl PURL] [--interface-version X.Y]
                                      [--digest ALG]... [--exclude PATTERN]... [--nuget-packages DIR]
          paccor-plugin-sbom verify --bundle DIR --trust DIR [--key-expiry ignored|informational|enforced]
                                    [--digest ALG]...

        generate writes DIR/plugin.cdx.json listing every file in DIR with its digests (SHA-384 by default), and the
        NuGet packages the bundle's .deps.json names, with their dependency graph and the producer and license from
        each package's .nuspec in the NuGet global packages folder. --producer and --author default to --supplier.
        --exclude leaves files that change at run time (configuration, generated output) out of the SBOM; the
        patterns are recorded in the signed SBOM, and a pattern may not match an assembly, library or script.
        Sign it with: gpg --armor --detach-sign --digest-algo SHA512 DIR/plugin.cdx.json
        verify runs the checks the plugin manager runs under the ENFORCED policy and exits 0 only if they pass.
        """;

    private static readonly IReadOnlySet<string> Repeatable = new HashSet<string> { "digest", "exclude" };

    public static int Main(string[] args) {
        return ToolOptions.Run(() => args.FirstOrDefault() switch {
            "generate" => Generate(ToolOptions.Parse(args[1..], Repeatable, Usage)),
            "verify" => Verify(ToolOptions.Parse(args[1..], Repeatable, Usage)),
            "-h" or "--help" or "help" => Help(0),
            _ => Help(2)
        });
    }

    private static int Help(int code) {
        (code == 0 ? Console.Out : Console.Error).WriteLine(Usage);
        return code;
    }

    private static int Generate(ToolOptions options) {
        string bundle = options.Required("bundle");
        string entryAssembly = options.Required("entry-assembly");
        if (!File.Exists(DirectoryInventory.FullPath(bundle, entryAssembly))) {
            throw new ArgumentException("The entry assembly is not in the bundle: " + entryAssembly);
        }
        Dictionary<string, string> properties = new() {
            [PluginSbomProperties.Name] = options.Required("name"),
            [PluginSbomProperties.EntryAssembly] = entryAssembly,
            [PluginSbomProperties.EntryType] = options.Required("entry-type"),
            [PluginSbomProperties.InterfaceVersion] = options.Optional("interface-version")
                ?? $"{HardwareManifestPlugin.IHardwareManifestPlugin.PluginMajorVersion}.{HardwareManifestPlugin.IHardwareManifestPlugin.PluginMinorVersion}"
        };
        string output = Path.Combine(bundle, DirectoryVerifier.DefaultSbomFileName);
        SbomMetadata metadata = options.WithCommon(
            new SbomMetadata(options.Required("name"), options.Required("version"), options.Required("supplier"),
                options.Optional("purl"), properties) {
                HashedFile = entryAssembly
            },
            output, "paccor-plugin-sbom");
        DirectorySbomDocument sbom = SbomGenerator.Generate(bundle, metadata, options.Digests(),
            exclusions: new SbomExclusions(options.All("exclude")));
        File.WriteAllBytes(output, sbom.ToJson());
        Console.WriteLine(ToolOptions.Summary(output, sbom));
        return 0;
    }

    private static int Verify(ToolOptions options) {
        DirectoryVerification result = DirectoryVerifier.Verify(options.Required("bundle"), OpenPgpTrustStore.Load(options.Required("trust")),
            new DirectoryVerificationOptions {
                KeyExpiry = options.KeyExpiry(),
                AcceptedDigests = options.Digests() ?? DigestAlgorithms.DefaultAccepted,
                ContinueAfterSignatureFailure = true
            });
        List<string> failures = [.. result.Failures];
        if (result.Sbom != null) {
            failures.AddRange(new[] { PluginSbomProperties.Name, PluginSbomProperties.EntryAssembly, PluginSbomProperties.EntryType }
                .Where(property => string.IsNullOrEmpty(result.Sbom.Properties.GetValueOrDefault(property)))
                .Select(property => "The SBOM does not declare " + property + "."));
        }
        return ToolOptions.Report(result.Notes, failures, failures.Count > 0 ? "" :
            $"OK: {result.Sbom!.Properties[PluginSbomProperties.Name]} {result.Sbom.ComponentVersion}, "
            + $"{result.Files.Count} files, signed by {result.Signature!.SignerFingerprint}.");
    }
}

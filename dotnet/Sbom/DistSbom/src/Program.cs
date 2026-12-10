using DirectorySbom;
using SbomTools;

namespace DistSbom;

/// <summary>
/// paccor-dist-sbom: SBOMs for release artifacts. Each artifact gets <c>ARTIFACT.cdx.json</c> beside it, recording the
/// artifact's digest and the inventory of its contents, and is signed with gpg as <c>ARTIFACT.cdx.json.asc</c>.
/// </summary>
public static class Program {
    private const string Usage = """
        Usage:
          paccor-dist-sbom generate --artifact FILE --name NAME --version VERSION --supplier SUPPLIER
                                    [--producer NAME] [--author NAME] [--license SPDX-EXPRESSION] [--purl PURL]
                                    [--type application|library|framework|...] [--contents DIR | --deps-json FILE]
                                    [--digest ALG]...
                                    [--exclude PATTERN]... [--first-party PATTERN]... [--nuget-packages DIR]
                                    [--require-complete] [--replace-signed]
          paccor-dist-sbom verify --artifact FILE --trust DIR [--contents DIR] [--sbom FILE]
                                  [--key-expiry ignored|informational|enforced] [--digest ALG]...
          paccor-dist-sbom check --dir DIR [--pattern PATTERN]...

        generate writes FILE.cdx.json with FILE's digest (SHA-384 by default) and an inventory of its contents: the
        entries of a zip-format archive (zip, jar, nupkg) are read directly; for other packages (rpm, deb) extract them
        first (dpkg-deb -x, or rpm2cpio | cpio -idm) and give the directory with --contents. Each CycloneDX SBOM in the
        contents (*.cdx.json) is linked as the description of its directory, and each .deps.json adds the .NET
        packages it names, with their dependency graph. For a single-file executable, give the .deps.json it was
        bundled with (obj/<configuration>/<framework>/<runtime>/NAME.deps.json) with --deps-json; the SBOM then
        records the executable's digest and the packages inside it. An SBOM named after a file (X.cdx.json beside X)
        describes that file only. Code nothing describes has unknown provenance unless a
        --first-party pattern declares it the artifact's own; --require-complete makes that an error. --producer
        and --author default to --supplier. Generating again over an SBOM for the same name and version makes its
        next version. It refuses to replace an SBOM that is already signed unless --replace-signed is given.
        Sign it with: gpg --armor --detach-sign --digest-algo SHA512 FILE.cdx.json
        verify checks the signature against the keys in --trust, the artifact's digest, its contents, and each link.
        check lists artifacts in DIR (by default *.zip, *.jar, *.rpm, *.deb, *.nupkg, *.snupkg, *.msi, *.tar.gz,
        *.tgz) that have no SBOM or no signature, and exits 1 if there are any.
        """;

    private static readonly IReadOnlySet<string> Repeatable = new HashSet<string> { "digest", "exclude", "pattern", "first-party" };
    private static readonly IReadOnlySet<string> Flags = new HashSet<string> { "replace-signed", "require-complete" };

    public static int Main(string[] args) {
        return ToolOptions.Run(() => args.FirstOrDefault() switch {
            "generate" => Generate(ToolOptions.Parse(args[1..], Repeatable, Usage, Flags)),
            "verify" => Verify(ToolOptions.Parse(args[1..], Repeatable, Usage, Flags)),
            "check" => Check(ToolOptions.Parse(args[1..], Repeatable, Usage, Flags)),
            "-h" or "--help" or "help" => Help(0),
            _ => Help(2)
        });
    }

    private static int Help(int code) {
        (code == 0 ? Console.Out : Console.Error).WriteLine(Usage);
        return code;
    }

    private static int Generate(ToolOptions options) {
        string artifact = options.Required("artifact");
        if (!File.Exists(artifact)) {
            throw new ArgumentException("Artifact not found: " + artifact);
        }
        string output = ArtifactSbom.SbomPathFor(artifact);
        if (File.Exists(output + DirectoryVerifier.SignatureSuffix) && !options.Flag("replace-signed")) {
            throw new ArgumentException(output + " is already signed; give --replace-signed to generate it again.");
        }
        string? contents = options.Optional("contents");
        if (contents != null && !Directory.Exists(contents)) {
            throw new ArgumentException("Contents directory not found: " + contents);
        }
        SbomMetadata metadata = options.WithCommon(
            new SbomMetadata(options.Required("name"), options.Required("version"), options.Required("supplier"),
                options.Optional("purl"), ComponentType: options.Optional("type") ?? "application") {
                FirstParty = options.All("first-party")
            },
            output, "paccor-dist-sbom");
        string? depsJson = options.Optional("deps-json");
        if (depsJson != null && (contents != null || !File.Exists(depsJson))) {
            throw new ArgumentException(contents != null ? "Give --contents or --deps-json, not both." : "File not found: " + depsJson);
        }
        DirectorySbomDocument sbom = ArtifactSbom.Generate(artifact, metadata, contents, options.Digests(),
            new SbomExclusions(options.All("exclude")), depsJson: depsJson);
        options.CheckCoverage(sbom);
        // A signature over an earlier SBOM would no longer match.
        File.Delete(output + DirectoryVerifier.SignatureSuffix);
        File.WriteAllBytes(output, sbom.ToJson());
        Console.WriteLine(ToolOptions.Summary(output, sbom) + " Contents: " + sbom.Properties[ArtifactSbom.ContentsProperty] + ".");
        return 0;
    }

    private static int Verify(ToolOptions options) {
        string artifact = options.Required("artifact");
        DirectoryVerification result = ArtifactSbom.Verify(artifact, OpenPgpTrustStore.Load(options.Required("trust")),
            options.Optional("contents"),
            new DirectoryVerificationOptions {
                KeyExpiry = options.KeyExpiry(),
                AcceptedDigests = options.Digests() ?? DigestAlgorithms.DefaultAccepted,
                ContinueAfterSignatureFailure = true
            },
            options.Optional("sbom"));
        return ToolOptions.Report(result.Notes, result.Failures, result.Failures.Count > 0 ? "" :
            $"OK: {Path.GetFileName(artifact)} ({result.Sbom!.ComponentName} {result.Sbom.ComponentVersion}), "
            + $"{result.Files.Count} files, signed by {result.Signature!.SignerFingerprint}.");
    }

    private static int Check(ToolOptions options) {
        string directory = options.Required("dir");
        if (!Directory.Exists(directory)) {
            throw new ArgumentException("Directory not found: " + directory);
        }
        IReadOnlyList<string> patterns = options.All("pattern");
        IReadOnlyList<string> missing = ArtifactSbom.Unsigned(directory, patterns.Count > 0 ? patterns : null);
        return ToolOptions.Report([], missing, "OK: every artifact in " + directory + " has a signed SBOM.");
    }
}

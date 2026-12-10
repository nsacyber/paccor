using System.Security.Cryptography;

namespace DirectorySbom;

/// <summary>
/// SBOMs for release artifacts (archives and packages). The SBOM of <c>paccor-2.0.zip</c> is
/// <c>paccor-2.0.zip.cdx.json</c>, signed as <c>paccor-2.0.zip.cdx.json.asc</c>, beside the artifact. It records the
/// artifact's own digests on <c>metadata.component</c> and inventories its contents: the entries of a zip-format
/// archive (zip, jar, nupkg) directly, or the files of a package (rpm, deb) that the publisher extracted with the
/// platform's tools.
/// </summary>
public static class ArtifactSbom {
    public const string Suffix = ".cdx.json";

    /// <summary>SBOM property recording where the inventory came from: archive, extracted or none.</summary>
    public const string ContentsProperty = "paccor:artifact:contents";
    public const string ContentsArchive = "archive";
    public const string ContentsExtracted = "extracted";
    public const string ContentsNone = "none";

    /// <summary>
    /// SBOM property listing the symbolic links of extracted contents, one "path -> target" per line. Links are package
    /// metadata, not files: they are recorded and compared exactly, never followed.
    /// </summary>
    public const string LinksProperty = "paccor:artifact:links";

    /// <summary>Artifact patterns <see cref="Unsigned"/> checks by default.</summary>
    public static readonly IReadOnlyList<string> DefaultArtifactPatterns = [
        "*.zip", "*.jar", "*.rpm", "*.deb", "*.nupkg", "*.snupkg", "*.msi", "*.tar.gz", "*.tgz"
    ];

    private static bool IsNuspec(InventoryEntry entry) => !entry.Path.Contains('/') && entry.Path.EndsWith(".nuspec", StringComparison.OrdinalIgnoreCase);

    /// <returns>The SBOM path for an artifact.</returns>
    public static string SbomPathFor(string artifact) => artifact + Suffix;

    /// <param name="artifact">The artifact file.</param>
    /// <param name="metadata">What the SBOM says about the artifact.</param>
    /// <param name="contentsDirectory">The artifact's extracted contents, for formats this library does not read;
    /// null to read a zip-format archive directly, or to record only the artifact's digest.</param>
    /// <param name="digestAlgorithms">Digests to record; SHA-384 by default.</param>
    /// <param name="exclusions">Contents to leave out; never code.</param>
    /// <param name="timestamp">Generation time; now by default.</param>
    /// <param name="depsJson">The .deps.json a single-file executable was bundled with, read for the packages and
    /// dependency graph inside the executable; it is not inventoried.</param>
    /// <exception cref="ArgumentException">An algorithm cannot be computed, an exclusion matches code, or dependency
    /// information cannot be read.</exception>
    public static DirectorySbomDocument Generate(string artifact, SbomMetadata metadata, string? contentsDirectory = null,
                                                 IEnumerable<string>? digestAlgorithms = null, SbomExclusions? exclusions = null,
                                                 DateTimeOffset? timestamp = null, string? depsJson = null) {
        List<string> algorithms = SbomGenerator.Algorithms(digestAlgorithms);
        (IReadOnlyList<InventoryEntry> entries, string source, IReadOnlyList<string> links) = Contents(artifact, contentsDirectory);
        IReadOnlyDictionary<string, string> artifactHashes;
        using (FileStream stream = File.OpenRead(artifact)) {
            artifactHashes = DigestAlgorithms.ComputeAll(algorithms, stream);
        }
        Dictionary<string, string> properties = new() { [ContentsProperty] = source };
        if (links.Count > 0) {
            properties[LinksProperty] = string.Join("\n", links);
        }
        List<InventoryEntry> graphSources = depsJson == null ? [] : [new InventoryEntry(Path.GetFileName(depsJson), depsJson, () => File.OpenRead(depsJson))];
        bool nugetPackage = artifact.EndsWith(".nupkg", StringComparison.OrdinalIgnoreCase) || artifact.EndsWith(".snupkg", StringComparison.OrdinalIgnoreCase);
        if (nugetPackage && entries.FirstOrDefault(IsNuspec) is { } nuspecEntry) {
            // Projects the package was built with that ship as their own packages are dependencies, not contents.
            using Stream stream = nuspecEntry.Open();
            metadata = metadata with {
                PackagedProjects = Nuspec.Read(stream, metadata.Name, metadata.Version)?.DependencyIds,
                LocalPackages = Path.GetDirectoryName(Path.GetFullPath(artifact))
            };
        }
        return SbomGenerator.Document(metadata, entries, algorithms, exclusions, timestamp, artifactHashes, properties, graphSources);
    }

    /// <summary>
    /// Verify an artifact against its signed SBOM: the signature, the artifact's own digest, and its contents.
    /// </summary>
    /// <param name="artifact">The artifact file.</param>
    /// <param name="trust">Trusted signing keys.</param>
    /// <param name="contentsDirectory">The artifact's extracted contents, required when the SBOM inventoried extracted
    /// contents; otherwise null.</param>
    /// <param name="options">Accepted digests, key expiry, and so on. The SBOM file name option is not used.</param>
    /// <param name="sbomPath">The SBOM, if it is not beside the artifact.</param>
    public static DirectoryVerification Verify(string artifact, OpenPgpTrustStore trust, string? contentsDirectory = null,
                                               DirectoryVerificationOptions? options = null, string? sbomPath = null) {
        DirectoryVerificationOptions opts = DirectoryVerifier.Validated(options);
        return DirectoryVerifier.VerifySigned(sbomPath ?? SbomPathFor(artifact), trust, opts,
            sbom => {
                string source = sbom.Properties.GetValueOrDefault(ContentsProperty, ContentsNone);
                if (source == ContentsExtracted && contentsDirectory == null) {
                    throw new ArgumentException("The SBOM inventories the extracted contents of " + Path.GetFileName(artifact)
                                                + "; extract the package and give the directory.");
                }
                if (source == ContentsNone && contentsDirectory == null) {
                    return [];
                }
                (IReadOnlyList<InventoryEntry> entries, _, IReadOnlyList<string> links) = Contents(artifact, contentsDirectory);
                List<string> recorded = [.. sbom.Properties.GetValueOrDefault(LinksProperty, "").Split('\n', StringSplitOptions.RemoveEmptyEntries)];
                if (!recorded.SequenceEqual(links)) {
                    throw new ArgumentException("The symbolic links in the contents (" + string.Join(", ", links)
                                                + ") differ from those the SBOM records (" + string.Join(", ", recorded) + ").");
                }
                return entries;
            },
            (sbom, failures, _) => CheckArtifactDigest(artifact, sbom, opts, failures));
    }

    private static void CheckArtifactDigest(string artifact, DirectorySbomDocument sbom, DirectoryVerificationOptions opts, List<string> failures) {
        if (!File.Exists(artifact)) {
            failures.Add("The artifact is missing: " + artifact);
            return;
        }
        List<string> computable = [.. sbom.ComponentHashes.Keys.Where(DigestAlgorithms.IsComputable)];
        IReadOnlyDictionary<string, string> actual;
        using (FileStream stream = File.OpenRead(artifact)) {
            actual = DigestAlgorithms.ComputeAll(computable, stream);
        }
        HashSet<string> matched = [];
        foreach ((string algorithm, string digest) in actual) {
            if (CryptographicOperations.FixedTimeEquals(Convert.FromHexString(digest), Convert.FromHexString(sbom.ComponentHashes[algorithm]))) {
                matched.Add(algorithm);
            } else {
                failures.Add(algorithm + " of the artifact " + Path.GetFileName(artifact) + " does not match the SBOM.");
            }
        }
        if (!opts.AcceptedDigests.Any(matched.Contains)) {
            failures.Add("No accepted digest (" + string.Join(", ", opts.AcceptedDigests) + ") of the artifact " + Path.GetFileName(artifact) + " was verified.");
        }
    }

    private static (IReadOnlyList<InventoryEntry> Entries, string Source, IReadOnlyList<string> Links) Contents(string artifact, string? contentsDirectory) {
        if (contentsDirectory != null) {
            List<string> links = [];
            return (Inventory.FromDirectory(contentsDirectory, [], links), ContentsExtracted, links);
        }
        return Inventory.IsZip(artifact) ? (Inventory.FromZip(artifact), ContentsArchive, []) : ([], ContentsNone, []);
    }

    /// <summary>
    /// Artifacts in a directory that lack an SBOM or its signature, so a release cannot go out with one missing.
    /// </summary>
    /// <param name="directory">Where the artifacts are.</param>
    /// <param name="patterns">File name patterns of artifacts; <see cref="DefaultArtifactPatterns"/> when null.</param>
    /// <returns>One message per missing file, in name order.</returns>
    public static IReadOnlyList<string> Unsigned(string directory, IEnumerable<string>? patterns = null) {
        SbomExclusions artifacts = new(patterns ?? DefaultArtifactPatterns);
        return [.. Directory.EnumerateFiles(directory)
            .Select(Path.GetFileName)
            .OfType<string>()
            .Where(artifacts.Matches)
            .Order(StringComparer.Ordinal)
            .SelectMany(name => new[] {
                File.Exists(Path.Combine(directory, name + Suffix)) ? null : name + ": no SBOM (" + name + Suffix + ")",
                File.Exists(Path.Combine(directory, name + Suffix + DirectoryVerifier.SignatureSuffix)) ? null
                    : name + ": the SBOM is not signed (" + name + Suffix + DirectoryVerifier.SignatureSuffix + ")"
            })
            .OfType<string>()];
    }
}

using System.Reflection;

namespace DirectorySbom;

/// <summary>
/// What the SBOM says about the target component (the directory's contents as a package, or a release artifact), and
/// about the SBOM itself.
/// </summary>
/// <param name="Name">Component name, e.g. "paccor.pcie".</param>
/// <param name="Version">Component version.</param>
/// <param name="Supplier">Organization that supplies the component.</param>
/// <param name="Purl">Package URL, e.g. "pkg:nuget/paccor.pcie@1.0.0"; optional, but it is the component's identifier.</param>
/// <param name="Properties">Namespaced properties, e.g. the paccor:plugin:* properties.</param>
/// <param name="ComponentType">CycloneDX component type; "library" by default.</param>
public sealed record SbomMetadata(
    string Name,
    string Version,
    string Supplier,
    string? Purl = null,
    IReadOnlyDictionary<string, string>? Properties = null,
    string ComponentType = "library") {

    /// <summary>Organization that created the component (Component Producer); the supplier when not given.</summary>
    public string? Producer { get; init; }

    /// <summary>Organization that creates the SBOM (SBOM Author); the producer when not given.</summary>
    public string? Author { get; init; }

    /// <summary>SPDX license expression of the component; recorded as unknown when not given.</summary>
    public string? License { get; init; }

    /// <summary>Tool recorded as generating the SBOM; this library when not given.</summary>
    public SbomTool? Tool { get; init; }

    /// <summary>CycloneDX lifecycle phase (SBOM Generation Context). paccor inventories built output: "post-build".</summary>
    public string Lifecycle { get; init; } = "post-build";

    /// <summary>
    /// Patterns of files the component provides itself, for code that no dependency graph or linked SBOM describes.
    /// Null when every such file is the component's own, as in a plugin bundle (its project's build output).
    /// </summary>
    public IReadOnlyList<string>? FirstParty { get; init; }

    /// <summary>NuGet global packages folder for package metadata; NUGET_PACKAGES or ~/.nuget/packages when not given.</summary>
    public string? NuGetPackages { get; init; }

    /// <summary>Inventory path of the file whose digests are the component's own (a plugin's entry assembly).</summary>
    public string? HashedFile { get; init; }

    /// <summary>
    /// The SBOM being replaced, if any. When it describes the same component (name, version and digest), the new SBOM
    /// is its next version (same serial number, version + 1); otherwise it is a new SBOM.
    /// </summary>
    public DirectorySbomDocument? Previous { get; init; }

    /// <summary>
    /// For a NuGet package: the package IDs its .nuspec depends on (see <see cref="ComponentGraph"/>). Set by
    /// <see cref="ArtifactSbom"/>.
    /// </summary>
    internal IReadOnlySet<string>? PackagedProjects { get; init; }

    /// <summary>Directory of packages released alongside a NuGet package. Set by <see cref="ArtifactSbom"/>.</summary>
    internal string? LocalPackages { get; init; }
}

/// <summary>
/// Inventories a directory into a CycloneDX SBOM.
/// </summary>
public static class SbomGenerator {
    /// <param name="directory">The directory to inventory. The SBOM and its signature, if present, are left out.</param>
    /// <param name="metadata">What the SBOM says about the package.</param>
    /// <param name="digestAlgorithms">Digests to record for each file; SHA-384 by default.</param>
    /// <param name="sbomFileName">Name the SBOM will have in the directory.</param>
    /// <param name="timestamp">Generation time; now by default.</param>
    /// <param name="exclusions">Files to leave out of the inventory (recorded in the SBOM); never code.</param>
    /// <exception cref="ArgumentException">An algorithm cannot be computed, an exclusion matches a file that can run, or
    /// dependency information in the directory cannot be read.</exception>
    public static DirectorySbomDocument Generate(string directory, SbomMetadata metadata, IEnumerable<string>? digestAlgorithms = null,
                                                 string sbomFileName = DirectoryVerifier.DefaultSbomFileName, DateTimeOffset? timestamp = null,
                                                 SbomExclusions? exclusions = null) {
        IReadOnlyList<InventoryEntry> entries = Inventory.FromDirectory(directory, [sbomFileName, sbomFileName + DirectoryVerifier.SignatureSuffix]);
        return Document(metadata, entries, Algorithms(digestAlgorithms), exclusions, timestamp, null);
    }

    internal static List<string> Algorithms(IEnumerable<string>? digestAlgorithms) {
        List<string> algorithms = [.. (digestAlgorithms ?? [DigestAlgorithms.DefaultGenerated]).Distinct(StringComparer.Ordinal)];
        foreach (string algorithm in algorithms.Where(a => !DigestAlgorithms.IsComputable(a))) {
            throw new ArgumentException("Unsupported digest algorithm: " + algorithm, nameof(digestAlgorithms));
        }
        return algorithms;
    }

    /// <summary>
    /// The SBOM of an inventory: every file not excluded, with digests, and the components the dependency information
    /// in it describes (see <see cref="ComponentGraph"/>).
    /// </summary>
    internal static DirectorySbomDocument Document(SbomMetadata metadata, IReadOnlyList<InventoryEntry> entries, IReadOnlyCollection<string> algorithms,
                                                   SbomExclusions? exclusions, DateTimeOffset? timestamp,
                                                   IReadOnlyDictionary<string, string>? componentHashes, IReadOnlyDictionary<string, string>? extraProperties = null,
                                                   IReadOnlyList<InventoryEntry>? graphSources = null) {
        SbomExclusions excluded = exclusions ?? new SbomExclusions([]);
        foreach (InventoryEntry code in entries.Where(entry => excluded.Matches(entry.Path) && SbomExclusions.IsCode(entry.Path))) {
            throw new ArgumentException("An exclusion pattern matches a file that can run, which must be inventoried: " + code.Path);
        }
        List<InventoryEntry> inventoried = [.. entries.Where(entry => !excluded.Matches(entry.Path))];
        Dictionary<string, SbomFile> files = inventoried.ToDictionary(entry => entry.Path, entry => {
            using Stream stream = entry.Open();
            return new SbomFile(entry.Path, DigestAlgorithms.ComputeAll(algorithms, stream));
        }, StringComparer.Ordinal);

        Dictionary<string, string> properties = new(metadata.Properties ?? new Dictionary<string, string>(), StringComparer.Ordinal);
        foreach ((string name, string value) in extraProperties ?? new Dictionary<string, string>()) {
            properties[name] = value;
        }
        if (excluded.Patterns.Count > 0) {
            properties[SbomExclusions.Property] = excluded.PropertyValue;
        }
        PathPatterns? firstParty = metadata.FirstParty == null ? null : new PathPatterns(metadata.FirstParty);
        if (firstParty?.Patterns.Count > 0) {
            properties[SbomProperties.FirstParty] = firstParty.PropertyValue;
        }

        string targetRef = metadata.Purl ?? metadata.Name + "@" + metadata.Version;
        ComponentGraph.Result graph = ComponentGraph.Build(inventoried, files, targetRef, firstParty, DepsJson.PackagesFolder(metadata.NuGetPackages), graphSources,
            metadata.PackagedProjects, metadata.LocalPackages);
        List<SbomFile> fileList = [.. files.Values
            .Select(file => graph.UnknownProvenance.Contains(file.Path) ? file with { Unknown = ["producer"] } : file)
            .OrderBy(file => file.Path, StringComparer.Ordinal)];

        IReadOnlyDictionary<string, string> targetHashes = componentHashes
            ?? (metadata.HashedFile != null && files.TryGetValue(metadata.HashedFile, out SbomFile? hashed) ? hashed.Hashes : new Dictionary<string, string>());
        List<SbomLicense> licenses = metadata.License != null ? [SbomLicense.Spdx(metadata.License)] : [];
        List<string> unknown = [];
        if (metadata.Purl == null) {
            unknown.Add("identifier");
        }
        if (targetHashes.Count == 0) {
            unknown.Add("hash");
        }
        if (licenses.Count == 0) {
            unknown.Add("license");
        }

        bool revision = IsRevision(metadata.Previous, metadata, targetHashes);
        string producer = metadata.Producer ?? metadata.Supplier;
        return new DirectorySbomDocument(
            revision ? metadata.Previous!.SerialNumber : "urn:uuid:" + Guid.NewGuid(),
            revision ? metadata.Previous!.Version + 1 : 1,
            timestamp ?? DateTimeOffset.UtcNow,
            metadata.Supplier,
            metadata.ComponentType,
            metadata.Name,
            metadata.Version,
            metadata.Purl,
            properties,
            fileList,
            targetHashes) {
            BomRef = targetRef,
            Producer = producer,
            Author = metadata.Author ?? producer,
            Licenses = licenses,
            Tool = metadata.Tool ?? DefaultTool,
            Lifecycle = metadata.Lifecycle,
            Components = graph.Components,
            DependsOn = graph.TargetDependsOn,
            Unknown = unknown,
            InventoryCompleteness = inventoried.Count < entries.Count ? "incomplete" : "complete",
            DependencyCompleteness = graph.Completeness
        };
    }

    /// <summary>
    /// A new SBOM revises the previous one (same serial number, next version) when it describes the same component:
    /// the same name and version and, where both record them, the same digests. A rebuilt artifact gets a new SBOM.
    /// </summary>
    private static bool IsRevision(DirectorySbomDocument? previous, SbomMetadata metadata, IReadOnlyDictionary<string, string> targetHashes) {
        if (previous == null || previous.ComponentName != metadata.Name || previous.ComponentVersion != metadata.Version) {
            return false;
        }
        List<string> common = [.. targetHashes.Keys.Where(previous.ComponentHashes.ContainsKey)];
        return common.All(alg => string.Equals(targetHashes[alg], previous.ComponentHashes[alg], StringComparison.OrdinalIgnoreCase))
               && (common.Count > 0 || (targetHashes.Count == 0 && previous.ComponentHashes.Count == 0));
    }

    /// <summary>This library, as the generating tool.</summary>
    public static SbomTool DefaultTool => ToolOf(typeof(SbomGenerator).Assembly, "paccor.DirectorySbom");

    /// <returns>A tool named <paramref name="name"/> at the assembly's informational version.</returns>
    public static SbomTool ToolOf(Assembly assembly, string name) {
        return new SbomTool(name, assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion
                                  ?? assembly.GetName().Version?.ToString() ?? "unknown");
    }
}

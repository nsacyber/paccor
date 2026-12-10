namespace DirectorySbom;

/// <summary>
/// What an inventory is made of, worked out from the dependency information inside it:
/// <list type="bullet">
///   <item>A CycloneDX SBOM in the inventory (<c>*.cdx.json</c>) describes its own directory tree. Its root component
///     becomes a component linked to that SBOM with a BOM-Link and the SBOM file's digests.</item>
///   <item>A <c>.deps.json</c> outside those trees gives the .NET packages an application or plugin loads and the graph
///     between them. Each package becomes a component with its purl, its .nupkg digest, and the producer and license
///     from its .nuspec. Projects built from source with the application are the target's own, except a project
///     that a NuGet package target depends on as a separate package: it is a package component too.</item>
///   <item>Each code file is then accounted for: listed by one of those, matched by digest to a component of a linked
///     SBOM, or declared the target's own. Code that is none of these has unknown provenance.</item>
/// </list>
/// </summary>
internal static class ComponentGraph {
    /// <param name="Components">Packages and linked components, with their files.</param>
    /// <param name="TargetDependsOn">The target's direct dependencies.</param>
    /// <param name="UnknownProvenance">Code files nothing describes.</param>
    /// <param name="Completeness">CycloneDX aggregate of the dependency graph.</param>
    internal sealed record Result(IReadOnlyList<SbomComponent> Components, IReadOnlyList<string> TargetDependsOn,
                                  IReadOnlySet<string> UnknownProvenance, string Completeness);

    private sealed class Builder(SbomComponent component) {
        public SbomComponent Component { get; set; } = component;
        public List<string> Files { get; } = [];
        public HashSet<string> DependencyKeys { get; } = new(StringComparer.OrdinalIgnoreCase);

        public SbomComponent Build(IReadOnlyList<string> dependsOn) => Component with { FilePaths = Files, DependsOn = dependsOn };
    }

    /// <param name="entries">The inventory, without excluded files.</param>
    /// <param name="files">Digests of each inventoried file.</param>
    /// <param name="targetRef">The target's reference, which component references must not repeat.</param>
    /// <param name="firstParty">Files the target provides itself; null when every file nothing else describes is the
    /// target's own (a plugin bundle is its project's build output).</param>
    /// <param name="packagesFolder">NuGet global packages folder, for package metadata.</param>
    /// <exception cref="ArgumentException">A linked SBOM or .deps.json cannot be read, or a linked SBOM lists a file with
    /// different digests than the file has.</exception>
    /// <param name="graphSources">.deps.json files read for their dependency graph only, not inventoried (the
    /// .deps.json a single-file executable or a library package was built with).</param>
    /// <param name="packagedProjects">For a NuGet package target: the package IDs its .nuspec depends on. A project the
    /// .deps.json lists under one of these IDs was built with the target but ships as its own package.</param>
    /// <param name="localPackages">Directory of packages released alongside the target, read for those packages'
    /// metadata and digests.</param>
    public static Result Build(IReadOnlyList<InventoryEntry> entries, IReadOnlyDictionary<string, SbomFile> files, string targetRef,
                               PathPatterns? firstParty, string packagesFolder, IReadOnlyList<InventoryEntry>? graphSources = null,
                               IReadOnlySet<string>? packagedProjects = null, string? localPackages = null) {
        HashSet<string> references = new(StringComparer.Ordinal) { targetRef };
        string Unique(string reference) {
            string candidate = reference;
            for (int i = 2; !references.Add(candidate); i++) {
                candidate = reference + "#" + i;
            }
            return candidate;
        }

        List<(LinkedBom Bom, Builder Builder)> links = [.. entries
            .Where(entry => entry.Path.EndsWith(".cdx.json", StringComparison.OrdinalIgnoreCase))
            .Select(entry => LinkedBom.Read(entry.Path, ReadAll(entry)) with {
                DescribedFile = files.ContainsKey(entry.Path[..^".cdx.json".Length]) ? entry.Path[..^".cdx.json".Length] : null
            })
            .Select(bom => (bom, new Builder(bom.Root with {
                BomRef = Unique(bom.Root.BomRef),
                Link = new SbomLink(bom.Path, bom.BomLink, files[bom.Path].Hashes)
            })))];
        (LinkedBom Bom, Builder Builder)? LinkFor(string path) =>
            links.Where(l => l.Bom.Covers(path)).OrderByDescending(l => l.Bom.Specificity).Cast<(LinkedBom, Builder)?>().FirstOrDefault();

        Dictionary<string, Builder> packages = new(StringComparer.OrdinalIgnoreCase);
        Dictionary<string, Builder> fileOwners = new(StringComparer.Ordinal);
        HashSet<string> ownFiles = new(StringComparer.Ordinal);
        HashSet<string> targetDependencyKeys = new(StringComparer.OrdinalIgnoreCase);
        List<InventoryEntry> depsFiles = [.. entries.Where(e => e.Path.EndsWith(".deps.json", StringComparison.OrdinalIgnoreCase) && LinkFor(e.Path) == null),
                                          .. graphSources ?? []];
        foreach (InventoryEntry deps in depsFiles) {
            foreach (DepsLibrary library in DepsJson.Read(deps.Path, ReadAll(deps))) {
                bool separatePackage = library.Type == "project" && packagedProjects?.Contains(library.Name) == true;
                if (!library.IsPackage && !separatePackage) {
                    ownFiles.UnionWith(library.Files);
                    targetDependencyKeys.UnionWith(library.Dependencies);
                    continue;
                }
                string key = library.Name + "/" + library.Version;
                if (!packages.TryGetValue(key, out Builder? builder)) {
                    (string? producer, SbomLicense? license) = DepsJson.PackageMetadata(packagesFolder, library.Name, library.Version);
                    string? sha512 = library.Sha512 ?? DepsJson.PackageSha512(packagesFolder, library.Name, library.Version);
                    // A package released with the target is not restored from a feed: read it from beside the target.
                    if (separatePackage && localPackages != null && DepsJson.LocalPackage(localPackages, library.Name, library.Version) is { } local) {
                        (producer, license, sha512) = local;
                    }
                    Dictionary<string, string> hashes = new(StringComparer.Ordinal);
                    List<string> unknown = [];
                    if (sha512 != null) {
                        hashes[DigestAlgorithms.Sha512] = sha512;
                    } else {
                        unknown.Add("hash");
                    }
                    if (producer == null) {
                        unknown.Add("producer");
                    }
                    if (license == null) {
                        unknown.Add("license");
                    }
                    builder = packages[key] = new Builder(new SbomComponent(Unique(library.Purl), "library", library.Name, library.Version,
                        library.Purl, producer, license == null ? [] : [license], hashes, [], [], unknown));
                }
                builder.DependencyKeys.UnionWith(library.Dependencies.Select(PackageKey));
                foreach (string file in library.Files.Where(files.ContainsKey)) {
                    fileOwners.TryAdd(file, builder);
                }
            }
        }

        HashSet<string> unknownProvenance = new(StringComparer.Ordinal);
        bool Declared(string path) => firstParty == null || firstParty.Matches(path);
        foreach (SbomFile file in files.Values) {
            bool code = SbomExclusions.IsCode(file.Path);
            if (fileOwners.TryGetValue(file.Path, out Builder? owner)) {
                owner.Files.Add(file.Path);
            } else if (ownFiles.Contains(file.Path)) {
                // The target's own build output.
            } else if (LinkFor(file.Path) is (LinkedBom bom, Builder linked)) {
                linked.Files.Add(file.Path);
                if (code && !DescribedBy(bom, file) && !Declared(file.Path)) {
                    unknownProvenance.Add(file.Path);
                }
            } else if (links.FirstOrDefault(l => MatchesDigest(l.Bom, file)) is { Builder: not null } match) {
                match.Builder.Files.Add(file.Path);
            } else if (code && !Declared(file.Path)) {
                unknownProvenance.Add(file.Path);
            }
        }

        List<SbomComponent> components = [];
        foreach (Builder builder in packages.Values) {
            components.Add(builder.Build([.. builder.DependencyKeys.Where(packages.ContainsKey).Select(k => packages[k].Component.BomRef)]));
        }
        components.AddRange(links.Select(l => l.Builder.Build([])));

        // The target depends on the packages its own projects reference and on each linked component; a package nothing
        // reaches (such as a self-contained application's runtime pack) is a direct dependency too.
        List<string> targetDependsOn = [.. targetDependencyKeys.Select(PackageKey).Where(packages.ContainsKey).Select(k => packages[k].Component.BomRef)];
        targetDependsOn.AddRange(links.Select(l => l.Builder.Component.BomRef));
        HashSet<string> reached = Reachable(targetDependsOn, components);
        targetDependsOn.AddRange(components.Where(c => c.Link == null && !reached.Contains(c.BomRef)).Select(c => c.BomRef));

        bool hasGraph = links.Count > 0 || depsFiles.Count > 0;
        string completeness = unknownProvenance.Count > 0 ? "incomplete" : hasGraph || firstParty != null ? "complete" : "unknown";
        return new Result(components, [.. targetDependsOn.Distinct(StringComparer.Ordinal)], unknownProvenance, completeness);
    }

    /// <summary>Dependency keys name a runtime pack with its prefix; packages are keyed without it.</summary>
    private static string PackageKey(string key) {
        return key.StartsWith("runtimepack.", StringComparison.Ordinal) ? key["runtimepack.".Length..] : key;
    }

    /// <summary>
    /// True if the linked SBOM lists the file (it must then agree on every digest both give) or a component of it has
    /// one of the file's digests.
    /// </summary>
    private static bool DescribedBy(LinkedBom bom, SbomFile file) {
        if (bom.Files.TryGetValue(bom.Relative(file.Path), out IReadOnlyDictionary<string, string>? listed)) {
            List<string> common = [.. listed.Keys.Where(file.Hashes.ContainsKey)];
            if (common.Any(alg => !string.Equals(listed[alg], file.Hashes[alg], StringComparison.OrdinalIgnoreCase))) {
                throw new ArgumentException(file.Path + " does not match its entry in " + bom.Path + ".");
            }
            return common.Count > 0;
        }
        return MatchesDigest(bom, file);
    }

    private static bool MatchesDigest(LinkedBom bom, SbomFile file) {
        return file.Hashes.Any(h => bom.Digests.Contains(h.Key + ":" + h.Value));
    }

    private static HashSet<string> Reachable(IEnumerable<string> roots, IReadOnlyList<SbomComponent> components) {
        Dictionary<string, SbomComponent> byRef = components.ToDictionary(c => c.BomRef, StringComparer.Ordinal);
        HashSet<string> reached = new(StringComparer.Ordinal);
        Stack<string> pending = new(roots);
        while (pending.TryPop(out string? reference)) {
            if (reached.Add(reference) && byRef.TryGetValue(reference, out SbomComponent? component)) {
                foreach (string next in component.DependsOn) {
                    pending.Push(next);
                }
            }
        }
        return reached;
    }

    private static byte[] ReadAll(InventoryEntry entry) {
        using Stream stream = entry.Open();
        using MemoryStream copy = new();
        stream.CopyTo(copy);
        return copy.ToArray();
    }
}

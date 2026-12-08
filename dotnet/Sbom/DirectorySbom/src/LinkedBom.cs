using System.Text.Json.Nodes;

namespace DirectorySbom;

/// <summary>
/// A CycloneDX SBOM found in an inventory (a plugin bundle's <c>plugin.cdx.json</c>, or the Java runtime SBOM
/// <c>lib/paccor.cdx.json</c>). It describes the files of its own directory tree, which an SBOM that contains it links
/// to rather than repeats. Any CycloneDX 1.x JSON document with a serial number and a <c>metadata.component</c> can be
/// linked.
/// </summary>
/// <param name="Path">Path of the SBOM within the inventory.</param>
/// <param name="BomLink"><c>urn:cdx:serial/version</c>.</param>
/// <param name="Root">The component the SBOM describes.</param>
/// <param name="RootType">CycloneDX type of that component.</param>
/// <param name="Files">Its file components: path relative to the SBOM's directory, to digests.</param>
/// <param name="Digests">Every digest any of its components carries, as "ALG:hex".</param>
internal sealed record LinkedBom(
    string Path,
    string BomLink,
    SbomComponent Root,
    string RootType,
    IReadOnlyDictionary<string, IReadOnlyDictionary<string, string>> Files,
    IReadOnlySet<string> Digests) {

    /// <summary>
    /// The one file the SBOM describes, when it is named after it (<c>X.cdx.json</c> beside <c>X</c>, as artifact SBOMs
    /// are); otherwise null, and it describes its directory tree.
    /// </summary>
    public string? DescribedFile { get; init; }

    /// <summary>The directory the SBOM describes: its own, "" at the top.</summary>
    public string Directory => Path.Contains('/') ? Path[..Path.LastIndexOf('/')] : "";

    /// <summary>How specific the SBOM's scope is; the most specific SBOM that covers a file describes it.</summary>
    public int Specificity => DescribedFile != null ? int.MaxValue : Directory.Length;

    /// <summary>True if the SBOM describes the path: its file (and the SBOM itself), or a path in its directory tree.</summary>
    public bool Covers(string path) {
        if (DescribedFile != null) {
            return path == DescribedFile || path.StartsWith(Path, StringComparison.Ordinal);
        }
        return Directory.Length == 0 || path.StartsWith(Directory + "/", StringComparison.Ordinal);
    }

    /// <summary>The path relative to the SBOM's directory.</summary>
    public string Relative(string path) => Directory.Length == 0 ? path : path[(Directory.Length + 1)..];

    /// <param name="path">Where the SBOM is in the inventory.</param>
    /// <param name="json">Its bytes.</param>
    /// <exception cref="ArgumentException">It is not a CycloneDX SBOM that can be linked.</exception>
    public static LinkedBom Read(string path, byte[] json) {
        JsonObject bom;
        try {
            bom = DirectorySbomDocument.ParseObject(json);
        } catch (SbomFormatException e) {
            throw new ArgumentException(path + " cannot be linked: " + e.Message);
        }
        string serial = DirectorySbomDocument.Text(bom, "serialNumber") ?? "";
        if (DirectorySbomDocument.Text(bom, "bomFormat") != "CycloneDX" || !DirectorySbomDocument.IsSerialNumber(serial)) {
            throw new ArgumentException(path + " cannot be linked: it is not a CycloneDX SBOM with a urn:uuid serial number.");
        }
        int version = bom["version"] is JsonValue v && v.TryGetValue(out int parsed) && parsed >= 1 ? parsed : 1;
        JsonObject metadata = bom["metadata"] as JsonObject ?? new JsonObject();
        JsonObject root = metadata["component"] as JsonObject
                          ?? throw new ArgumentException(path + " cannot be linked: it has no metadata.component.");
        string name = DirectorySbomDocument.Text(root, "name") ?? throw new ArgumentException(path + " cannot be linked: metadata.component has no name.");
        // The producer of the described component: named on the component, or as the supplier of what the SBOM
        // describes, or, for an SBOM a build tool writes about its own project, the organization that created the SBOM.
        string? producer = new[] {
            Name(root["manufacturer"]), Name(root["supplier"]), Name(metadata["supplier"]),
            DirectorySbomDocument.Text(root, "publisher"), Name(metadata["manufacturer"])
        }.FirstOrDefault(n => !string.IsNullOrWhiteSpace(n));
        IReadOnlyList<SbomLicense> licenses = DirectorySbomDocument.ReadLicenses(root);
        string? rootVersion = DirectorySbomDocument.Text(root, "version");
        List<string> unknown = [];
        if (producer == null) {
            unknown.Add("producer");
        }
        if (licenses.Count == 0) {
            unknown.Add("license");
        }
        if (rootVersion == null) {
            unknown.Add("version");
        }

        Dictionary<string, IReadOnlyDictionary<string, string>> files = new(StringComparer.Ordinal);
        HashSet<string> digests = new(StringComparer.Ordinal);
        AddDigests(root, digests);
        Collect(bom["components"] as JsonArray, files, digests);

        SbomComponent component = new(DirectorySbomDocument.Text(root, "purl") ?? name + "@" + (rootVersion ?? "unknown"),
            DirectorySbomDocument.Text(root, "type") ?? "library", name, rootVersion, DirectorySbomDocument.Text(root, "purl"),
            producer, licenses, DirectorySbomDocument.ReadHashes(root, path), [], [], unknown);
        return new LinkedBom(path, DirectorySbomDocument.BomLinkOf(serial, version), component, component.Type, files, digests);
    }

    private static string? Name(JsonNode? entity) => DirectorySbomDocument.Text(entity as JsonObject, "name");

    private static void Collect(JsonArray? components, Dictionary<string, IReadOnlyDictionary<string, string>> files, HashSet<string> digests) {
        foreach (JsonObject component in (components ?? []).OfType<JsonObject>()) {
            AddDigests(component, digests);
            if (DirectorySbomDocument.Text(component, "type") == "file" && DirectorySbomDocument.Text(component, "name") is string file) {
                files[file] = DirectorySbomDocument.ReadHashes(component, file);
            }
            Collect(component["components"] as JsonArray, files, digests);
        }
    }

    private static void AddDigests(JsonObject component, HashSet<string> digests) {
        foreach ((string alg, string content) in DirectorySbomDocument.ReadHashes(component, "component")) {
            digests.Add(alg + ":" + content);
        }
    }
}

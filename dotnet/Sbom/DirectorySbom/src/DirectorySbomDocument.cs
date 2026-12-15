using System.Globalization;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace DirectorySbom;

/// <summary>
/// The SBOM was missing a required field or had an invalid value.
/// </summary>
public sealed class SbomFormatException(string message) : Exception(message);

/// <summary>
/// The parts of a CycloneDX 1.6 SBOM that paccor writes and verifies. The document describes one target component (a
/// directory's contents as a package, or a release artifact), lists every inventoried file as a <c>file</c> component
/// with hashes, and records the components the target is made of: packages from a dependency graph and the root
/// components of linked SBOMs, each with its files nested under it.
/// </summary>
/// <param name="SerialNumber">urn:uuid serial number of the BOM.</param>
/// <param name="Version">BOM version, 1 or more; raised when an SBOM for the same component name and version is revised.</param>
/// <param name="Timestamp">When the BOM was generated.</param>
/// <param name="Supplier">Organization that supplies the target component.</param>
/// <param name="ComponentType">CycloneDX type of the target component, e.g. "library".</param>
/// <param name="ComponentName">Target component name.</param>
/// <param name="ComponentVersion">Target component version.</param>
/// <param name="Purl">Package URL of the target, if any.</param>
/// <param name="Properties">Namespaced properties of the target component.</param>
/// <param name="Files">Every inventoried file, whichever component it belongs to.</param>
/// <param name="ComponentHashes">Digests of the target component itself (for a release artifact, the artifact file):
/// algorithm to lowercase hex.</param>
public sealed record DirectorySbomDocument(
    string SerialNumber,
    int Version,
    DateTimeOffset Timestamp,
    string Supplier,
    string ComponentType,
    string ComponentName,
    string ComponentVersion,
    string? Purl,
    IReadOnlyDictionary<string, string> Properties,
    IReadOnlyList<SbomFile> Files,
    IReadOnlyDictionary<string, string>? ComponentHashes = null) {

    public const string SpecVersion = "1.6";

    /// <summary>Digests of the target component itself; never null.</summary>
    public IReadOnlyDictionary<string, string> ComponentHashes { get; init; } = ComponentHashes ?? new Dictionary<string, string>();

    /// <summary>Entity that created the SBOM (SBOM Author): <c>metadata.manufacturer</c>.</summary>
    public string? Author { get; init; }

    /// <summary>Entity that created the target component (Component Producer): <c>metadata.component.manufacturer</c>.</summary>
    public string? Producer { get; init; }

    /// <summary>Licenses of the target component.</summary>
    public IReadOnlyList<SbomLicense> Licenses { get; init; } = [];

    /// <summary>Tool that generated the SBOM.</summary>
    public SbomTool? Tool { get; init; }

    /// <summary>CycloneDX lifecycle phase the SBOM was generated in (SBOM Generation Context), e.g. "post-build".</summary>
    public string? Lifecycle { get; init; }

    /// <summary>Components the target is made of. Their files are also in <see cref="Files"/>.</summary>
    public IReadOnlyList<SbomComponent> Components { get; init; } = [];

    /// <summary>References of the target's direct dependencies.</summary>
    public IReadOnlyList<string> DependsOn { get; init; } = [];

    /// <summary>Minimum elements of the target that are unknown (see <see cref="SbomProperties.Unknown"/>).</summary>
    public IReadOnlyList<string> Unknown { get; init; } = [];

    /// <summary>CycloneDX composition aggregate of the file inventory ("complete" unless files were excluded).</summary>
    public string? InventoryCompleteness { get; init; }

    /// <summary>CycloneDX composition aggregate of the dependency graph: "complete", "incomplete" or "unknown".</summary>
    public string? DependencyCompleteness { get; init; }

    private readonly string? bomRef;

    /// <summary>The target component's reference: its purl, or its name and version.</summary>
    public string BomRef {
        get => bomRef ?? Purl ?? ComponentName + "@" + ComponentVersion;
        init => bomRef = value;
    }

    /// <summary>The SBOMs this one links to.</summary>
    public IEnumerable<SbomLink> Links => Components.Select(c => c.Link).OfType<SbomLink>();

    /// <summary>The BOM-Link that identifies this SBOM: <c>urn:cdx:serial/version</c>.</summary>
    public string BomLink => BomLinkOf(SerialNumber, Version);

    /// <returns>The BOM-Link of an SBOM with this serial number (urn:uuid:...) and version.</returns>
    public static string BomLinkOf(string serialNumber, int version) {
        return "urn:cdx:" + serialNumber["urn:uuid:".Length..] + "/" + version.ToString(CultureInfo.InvariantCulture);
    }

    /// <summary>
    /// Parse and check an SBOM. Unknown fields are allowed (CycloneDX documents may carry more); required ones must
    /// be present and well formed.
    /// </summary>
    /// <exception cref="SbomFormatException">A required field is missing or invalid.</exception>
    public static DirectorySbomDocument Parse(byte[] json) {
        JsonObject bom = ParseObject(json);
        Require(Text(bom, "bomFormat") == "CycloneDX", "bomFormat must be CycloneDX.");
        Require(Text(bom, "specVersion") == SpecVersion, "specVersion must be " + SpecVersion + ".");
        string serial = Text(bom, "serialNumber") ?? "";
        Require(IsSerialNumber(serial), "serialNumber must be a urn:uuid.");
        int version = bom["version"] is JsonValue v && v.TryGetValue(out int parsedVersion) ? parsedVersion : 0;
        Require(version >= 1, "version must be 1 or more.");

        JsonObject metadata = bom["metadata"] as JsonObject ?? throw new SbomFormatException("metadata is missing.");
        DateTimeOffset timestamp = DateTimeOffset.TryParse(Text(metadata, "timestamp"), CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal, out DateTimeOffset parsedTime)
            ? parsedTime : throw new SbomFormatException("metadata.timestamp is missing or invalid.");
        string supplier = Text(metadata["supplier"] as JsonObject, "name") ?? throw new SbomFormatException("metadata.supplier.name is missing.");
        JsonObject component = metadata["component"] as JsonObject ?? throw new SbomFormatException("metadata.component is missing.");
        string componentType = Required(component, "type", "metadata.component.type");
        string componentName = Required(component, "name", "metadata.component.name");
        string componentVersion = Required(component, "version", "metadata.component.version");
        Dictionary<string, string> properties = ReadProperties(component, "metadata.component");
        IReadOnlyList<string> targetUnknown = TakeList(properties, SbomProperties.Unknown);
        Dictionary<string, string> componentHashes = ReadHashes(component, "metadata.component");
        string targetRef = Text(component, "bom-ref") ?? Text(component, "purl") ?? componentName + "@" + componentVersion;

        List<SbomFile> files = [];
        HashSet<string> seen = new(StringComparer.Ordinal);
        List<(JsonObject Node, List<string> FilePaths)> owners = [];
        foreach (JsonNode? node in bom["components"] as JsonArray ?? throw new SbomFormatException("components is missing.")) {
            if (node is not JsonObject entry) {
                continue;
            }
            if (Text(entry, "type") == "file") {
                files.Add(ReadFile(entry, seen));
                continue;
            }
            List<string> owned = [];
            CollectNestedFiles(entry, files, seen, owned);
            owners.Add((entry, owned));
        }

        Dictionary<string, List<string>> dependencies = ReadDependencies(bom);
        List<SbomComponent> components = [.. owners
            .Where(owner => Text(owner.Node, "bom-ref") != null && Text(owner.Node, "name") != null)
            .Select(owner => ReadComponent(owner.Node, owner.FilePaths, dependencies))];
        (string? inventory, string? dependencyGraph) = ReadCompositions(bom, targetRef);

        return new DirectorySbomDocument(serial, version, timestamp, supplier, componentType, componentName,
            componentVersion, Text(component, "purl"), properties, files, componentHashes) {
            BomRef = targetRef,
            Author = Text(metadata["manufacturer"] as JsonObject, "name"),
            Producer = Text(component["manufacturer"] as JsonObject, "name"),
            Licenses = ReadLicenses(component),
            Tool = ReadTool(metadata),
            Lifecycle = (metadata["lifecycles"] as JsonArray ?? []).OfType<JsonObject>().Select(l => Text(l, "phase")).FirstOrDefault(p => p != null),
            Components = components,
            DependsOn = dependencies.GetValueOrDefault(targetRef) ?? [],
            Unknown = targetUnknown,
            InventoryCompleteness = inventory,
            DependencyCompleteness = dependencyGraph
        };
    }

    /// <summary>
    /// Write the SBOM as indented UTF-8 JSON (no BOM): files in ordinal path order, each nested under the component it
    /// belongs to, and components in reference order.
    /// </summary>
    public byte[] ToJson() {
        JsonObject target = new() {
            ["type"] = ComponentType,
            ["bom-ref"] = BomRef
        };
        if (Producer != null) {
            target["manufacturer"] = new JsonObject { ["name"] = Producer };
        }
        target["name"] = ComponentName;
        target["version"] = ComponentVersion;
        if (ComponentHashes.Count > 0) {
            target["hashes"] = HashArray(ComponentHashes);
        }
        if (Licenses.Count > 0) {
            target["licenses"] = LicenseArray(Licenses);
        }
        if (Purl != null) {
            target["purl"] = Purl;
        }
        AddProperties(target, Properties, Unknown);

        JsonObject metadata = new() {
            ["timestamp"] = Timestamp.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture)
        };
        if (Lifecycle != null) {
            metadata["lifecycles"] = new JsonArray(new JsonObject { ["phase"] = Lifecycle });
        }
        if (Tool != null) {
            metadata["tools"] = new JsonObject {
                ["components"] = new JsonArray(new JsonObject { ["type"] = "application", ["name"] = Tool.Name, ["version"] = Tool.Version })
            };
        }
        if (Author != null) {
            metadata["manufacturer"] = new JsonObject { ["name"] = Author };
        }
        metadata["supplier"] = new JsonObject { ["name"] = Supplier };
        metadata["component"] = target;

        Dictionary<string, SbomFile> byPath = Files.ToDictionary(f => f.Path, StringComparer.Ordinal);
        HashSet<string> nested = new(Components.SelectMany(c => c.FilePaths), StringComparer.Ordinal);
        JsonArray components = new([
            .. Files.Where(f => !nested.Contains(f.Path)).OrderBy(f => f.Path, StringComparer.Ordinal).Select(FileNode),
            .. Components.OrderBy(c => c.BomRef, StringComparer.Ordinal).Select(c => ComponentNode(c, byPath))
        ]);

        JsonObject bom = new() {
            ["bomFormat"] = "CycloneDX",
            ["specVersion"] = SpecVersion,
            ["serialNumber"] = SerialNumber,
            ["version"] = Version,
            ["metadata"] = metadata,
            ["components"] = components
        };
        // A component listed with an empty dependsOn has no dependencies. A linked component's dependencies are in its
        // own SBOM, so it is left out here rather than claimed to have none.
        if (DependsOn.Count > 0 || Components.Count > 0) {
            bom["dependencies"] = new JsonArray([
                DependencyNode(BomRef, DependsOn),
                .. Components.Where(c => c.Link == null).OrderBy(c => c.BomRef, StringComparer.Ordinal).Select(c => DependencyNode(c.BomRef, c.DependsOn))
            ]);
        }
        JsonArray compositions = [];
        if (InventoryCompleteness != null) {
            compositions.Add(new JsonObject { ["aggregate"] = InventoryCompleteness, ["assemblies"] = new JsonArray(BomRef) });
        }
        if (DependencyCompleteness != null) {
            compositions.Add(new JsonObject {
                ["aggregate"] = DependencyCompleteness,
                ["dependencies"] = new JsonArray([
                    BomRef, .. Components.Where(c => c.Link == null).Select(c => c.BomRef).Order(StringComparer.Ordinal).Select(r => (JsonNode)r)
                ])
            });
        }
        if (compositions.Count > 0) {
            bom["compositions"] = compositions;
        }
        string text = bom.ToJsonString(new JsonSerializerOptions { WriteIndented = true, Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping });
        return new UTF8Encoding(false).GetBytes(text + "\n");
    }

    /// <summary>
    /// A relative path with '/' separators and no empty, "." or ".." segments, no backslash, no drive or rooted form.
    /// </summary>
    public static bool IsSafeRelativePath(string path) {
        if (string.IsNullOrEmpty(path) || path.Contains('\\') || path.Contains(':') || path.StartsWith('/')) {
            return false;
        }
        return path.Split('/').All(segment => segment.Length > 0 && segment != "." && segment != ".."
                                              && !segment.Any(char.IsControl));
    }

    internal static bool IsSerialNumber(string serial) {
        return serial.StartsWith("urn:uuid:", StringComparison.Ordinal) && Guid.TryParse(serial["urn:uuid:".Length..], out _);
    }

    internal static JsonObject ParseObject(byte[] json) {
        JsonNode? root;
        try {
            root = JsonNode.Parse(json, documentOptions: new JsonDocumentOptions { MaxDepth = 64 });
        } catch (JsonException e) {
            throw new SbomFormatException("The SBOM is not valid JSON: " + e.Message);
        }
        return root as JsonObject ?? throw new SbomFormatException("The SBOM is not a JSON object.");
    }

    // Reading.

    private static SbomFile ReadFile(JsonObject entry, HashSet<string> seen) {
        string path = Required(entry, "name", "components[].name");
        Require(IsSafeRelativePath(path), "File path is not a safe relative path: " + path);
        Require(seen.Add(path), "File is listed twice: " + path);
        Dictionary<string, string> properties = ReadProperties(entry, path);
        return new SbomFile(path, ReadHashes(entry, path)) { Unknown = TakeList(properties, SbomProperties.Unknown) };
    }

    /// <summary>Files nested anywhere under a component belong to it.</summary>
    private static void CollectNestedFiles(JsonObject owner, List<SbomFile> files, HashSet<string> seen, List<string> owned) {
        foreach (JsonObject child in (owner["components"] as JsonArray ?? []).OfType<JsonObject>()) {
            if (Text(child, "type") == "file") {
                SbomFile file = ReadFile(child, seen);
                files.Add(file);
                owned.Add(file.Path);
            } else {
                CollectNestedFiles(child, files, seen, owned);
            }
        }
    }

    private static SbomComponent ReadComponent(JsonObject node, List<string> filePaths, Dictionary<string, List<string>> dependencies) {
        string bomRef = Text(node, "bom-ref")!;
        Dictionary<string, string> properties = ReadProperties(node, bomRef);
        IReadOnlyList<string> unknown = TakeList(properties, SbomProperties.Unknown);
        SbomLink? link = null;
        string? bomPath = properties.GetValueOrDefault(SbomProperties.BomPath);
        JsonObject? reference = (node["externalReferences"] as JsonArray ?? []).OfType<JsonObject>()
            .FirstOrDefault(r => Text(r, "type") == "bom" && (Text(r, "url") ?? "").StartsWith("urn:cdx:", StringComparison.Ordinal));
        if (bomPath != null && reference != null) {
            Require(IsSafeRelativePath(bomPath), "Linked SBOM path is not a safe relative path: " + bomPath);
            link = new SbomLink(bomPath, Text(reference, "url")!, ReadHashes(reference, bomPath));
        }
        return new SbomComponent(bomRef, Text(node, "type") ?? "library", Text(node, "name")!, Text(node, "version"),
            Text(node, "purl"), Text(node["manufacturer"] as JsonObject, "name"), ReadLicenses(node), ReadHashes(node, bomRef),
            filePaths, dependencies.GetValueOrDefault(bomRef) ?? [], unknown, link);
    }

    private static Dictionary<string, List<string>> ReadDependencies(JsonObject bom) {
        Dictionary<string, List<string>> dependencies = new(StringComparer.Ordinal);
        foreach (JsonObject dependency in (bom["dependencies"] as JsonArray ?? []).OfType<JsonObject>()) {
            string? reference = Text(dependency, "ref");
            if (reference != null) {
                dependencies[reference] = [.. References(dependency, "dependsOn")];
            }
        }
        return dependencies;
    }

    private static (string? Inventory, string? Dependencies) ReadCompositions(JsonObject bom, string targetRef) {
        string? inventory = null;
        string? dependencies = null;
        foreach (JsonObject composition in (bom["compositions"] as JsonArray ?? []).OfType<JsonObject>()) {
            string? aggregate = Text(composition, "aggregate");
            if (References(composition, "assemblies").Contains(targetRef)) {
                inventory = aggregate;
            }
            if (References(composition, "dependencies").Contains(targetRef)) {
                dependencies = aggregate;
            }
        }
        return (inventory, dependencies);
    }

    private static IEnumerable<string> References(JsonObject owner, string name) {
        return (owner[name] as JsonArray ?? []).OfType<JsonValue>().Select(v => v.TryGetValue(out string? s) ? s : null).OfType<string>();
    }

    private static SbomTool? ReadTool(JsonObject metadata) {
        JsonObject? tool = ((metadata["tools"] as JsonObject)?["components"] as JsonArray ?? []).OfType<JsonObject>().FirstOrDefault();
        string? name = Text(tool, "name");
        return name == null ? null : new SbomTool(name, Text(tool, "version") ?? "");
    }

    internal static IReadOnlyList<SbomLicense> ReadLicenses(JsonObject owner) {
        List<SbomLicense> licenses = [];
        foreach (JsonObject choice in (owner["licenses"] as JsonArray ?? []).OfType<JsonObject>()) {
            if (Text(choice, "expression") is string expression) {
                licenses.Add(SbomLicense.Spdx(expression));
            } else if (choice["license"] is JsonObject license) {
                string? id = Text(license, "id");
                licenses.Add(id != null ? SbomLicense.Spdx(id) : new SbomLicense(null, Text(license, "name"), Text(license, "url")));
            }
        }
        return licenses;
    }

    private static Dictionary<string, string> ReadProperties(JsonObject owner, string label) {
        Dictionary<string, string> properties = new(StringComparer.Ordinal);
        foreach (JsonNode? property in owner["properties"] as JsonArray ?? []) {
            string name = Required(property as JsonObject, "name", label + ".properties[].name");
            Require(properties.TryAdd(name, Text(property as JsonObject, "value") ?? ""), "Property " + name + " is given twice.");
        }
        return properties;
    }

    /// <summary>Removes a comma-separated property and returns its items.</summary>
    private static IReadOnlyList<string> TakeList(Dictionary<string, string> properties, string name) {
        if (!properties.Remove(name, out string? value)) {
            return [];
        }
        return [.. value.Split(',').Select(item => item.Trim()).Where(item => item.Length > 0)];
    }

    internal static Dictionary<string, string> ReadHashes(JsonObject owner, string label) {
        Dictionary<string, string> hashes = new(StringComparer.Ordinal);
        foreach (JsonNode? hash in owner["hashes"] as JsonArray ?? []) {
            string alg = Required(hash as JsonObject, "alg", "hashes[].alg");
            string content = Required(hash as JsonObject, "content", "hashes[].content").ToLowerInvariant();
            // Even length too: an odd number of digits is not whole bytes, and could not be compared.
            Require(content.Length > 0 && content.Length % 2 == 0 && content.All(Uri.IsHexDigit), "Digest of " + label + " is not hex.");
            Require(hashes.TryAdd(alg, content), alg + " is given twice for " + label + ".");
        }
        return hashes;
    }

    // Writing.

    private static JsonNode FileNode(SbomFile file) {
        JsonObject node = new() { ["type"] = "file", ["name"] = file.Path, ["hashes"] = HashArray(file.Hashes) };
        AddProperties(node, new Dictionary<string, string>(), file.Unknown);
        return node;
    }

    private static JsonNode ComponentNode(SbomComponent component, Dictionary<string, SbomFile> files) {
        JsonObject node = new() { ["type"] = component.Type, ["bom-ref"] = component.BomRef };
        if (component.Producer != null) {
            node["manufacturer"] = new JsonObject { ["name"] = component.Producer };
        }
        node["name"] = component.Name;
        if (component.Version != null) {
            node["version"] = component.Version;
        }
        if (component.Hashes.Count > 0) {
            node["hashes"] = HashArray(component.Hashes);
        }
        if (component.Licenses.Count > 0) {
            node["licenses"] = LicenseArray(component.Licenses);
        }
        if (component.Purl != null) {
            node["purl"] = component.Purl;
        }
        Dictionary<string, string> properties = new(StringComparer.Ordinal);
        if (component.Link != null) {
            node["externalReferences"] = new JsonArray(new JsonObject {
                ["url"] = component.Link.BomLink,
                ["comment"] = "SBOM of this component, at " + component.Link.Path,
                ["hashes"] = HashArray(component.Link.Hashes),
                ["type"] = "bom"
            });
            properties[SbomProperties.BomPath] = component.Link.Path;
        }
        AddProperties(node, properties, component.Unknown);
        List<string> nested = [.. component.FilePaths.Order(StringComparer.Ordinal)];
        if (nested.Count > 0) {
            node["components"] = new JsonArray([.. nested.Select(path => FileNode(files[path]))]);
        }
        return node;
    }

    private static void AddProperties(JsonObject owner, IReadOnlyDictionary<string, string> properties, IReadOnlyList<string> unknown) {
        Dictionary<string, string> all = new(properties, StringComparer.Ordinal);
        if (unknown.Count > 0) {
            all[SbomProperties.Unknown] = string.Join(",", unknown);
        }
        if (all.Count > 0) {
            owner["properties"] = new JsonArray([.. all.OrderBy(p => p.Key, StringComparer.Ordinal)
                .Select(p => (JsonNode)new JsonObject { ["name"] = p.Key, ["value"] = p.Value })]);
        }
    }

    private static JsonNode DependencyNode(string reference, IReadOnlyList<string> dependsOn) {
        return new JsonObject {
            ["ref"] = reference,
            ["dependsOn"] = new JsonArray([.. dependsOn.Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).Select(r => (JsonNode)r)])
        };
    }

    private static JsonArray HashArray(IReadOnlyDictionary<string, string> hashes) {
        return new JsonArray([.. hashes.OrderBy(h => h.Key, StringComparer.Ordinal)
            .Select(h => (JsonNode)new JsonObject { ["alg"] = h.Key, ["content"] = h.Value })]);
    }

    /// <summary>
    /// CycloneDX allows either license objects or a single expression. Expressions alone are combined into one;
    /// otherwise each license is an object, named where it has no SPDX identifier.
    /// </summary>
    private static JsonArray LicenseArray(IReadOnlyList<SbomLicense> licenses) {
        if (licenses.All(l => l.Expression != null)) {
            string expression = licenses.Count == 1
                ? licenses[0].Expression!
                : string.Join(" AND ", licenses.Select(l => "(" + l.Expression + ")"));
            return new JsonArray(new JsonObject { ["expression"] = expression });
        }
        return new JsonArray([.. licenses.Select(l => {
            JsonObject license = new() { ["name"] = l.Expression ?? l.Name ?? "unnamed" };
            if (l.Url != null) {
                license["url"] = l.Url;
            }
            return (JsonNode)new JsonObject { ["license"] = license };
        })]);
    }

    internal static string? Text(JsonObject? obj, string name) {
        return obj?[name] is JsonValue value && value.TryGetValue(out string? text) ? text : null;
    }

    private static string Required(JsonObject? obj, string name, string label) {
        string? text = Text(obj, name);
        return string.IsNullOrWhiteSpace(text) ? throw new SbomFormatException(label + " is missing.") : text;
    }

    private static void Require(bool condition, string message) {
        if (!condition) {
            throw new SbomFormatException(message);
        }
    }
}

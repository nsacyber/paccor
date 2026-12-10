using System.Text.Json;
using System.Text.Json.Nodes;
using System.Xml.Linq;

namespace DirectorySbom;

/// <summary>
/// One library of a .NET <c>.deps.json</c> file: the runtime's own record of what an application or plugin loads.
/// </summary>
/// <param name="Key">"name/version", as the file keys it.</param>
/// <param name="Name">Name as its producer gave it (a runtime pack without its "runtimepack." prefix).</param>
/// <param name="Version">Version.</param>
/// <param name="Type">"package" or "runtimepack" (from NuGet), or "project" or "reference" (built with the application).</param>
/// <param name="Sha512">SHA-512 of the NuGet package as lowercase hex, when the file records it.</param>
/// <param name="Files">Inventory paths of its runtime, native and resource assets.</param>
/// <param name="Dependencies">Keys of the libraries it depends on.</param>
internal sealed record DepsLibrary(string Key, string Name, string Version, string Type, string? Sha512,
                                   IReadOnlyList<string> Files, IReadOnlyList<string> Dependencies) {
    /// <summary>True for a library that comes from NuGet; other libraries were built from source with the application.</summary>
    public bool IsPackage => Type is "package" or "runtimepack";

    public string Purl => "pkg:nuget/" + Name + "@" + Version;
}

/// <summary>
/// Reads <c>.deps.json</c> files and the NuGet metadata of the packages they name.
/// </summary>
internal static class DepsJson {
    private const string RuntimePackPrefix = "runtimepack.";

    /// <param name="path">Inventory path of the .deps.json file; asset paths are relative to its directory.</param>
    /// <param name="json">Its bytes.</param>
    /// <exception cref="ArgumentException">The file cannot be read.</exception>
    public static IReadOnlyList<DepsLibrary> Read(string path, byte[] json) {
        JsonObject root;
        try {
            root = JsonNode.Parse(json, documentOptions: new JsonDocumentOptions { MaxDepth = 64 }) as JsonObject
                   ?? throw new JsonException("not a JSON object");
        } catch (JsonException e) {
            throw new ArgumentException(path + " is not a valid .deps.json file: " + e.Message);
        }
        string directory = path.Contains('/') ? path[..(path.LastIndexOf('/') + 1)] : "";
        string? runtimeTarget = DirectorySbomDocument.Text(root["runtimeTarget"] as JsonObject, "name");
        JsonObject targets = root["targets"] as JsonObject ?? [];
        JsonObject target = (runtimeTarget != null ? targets[runtimeTarget] as JsonObject : null)
                            ?? targets.Select(t => t.Value).OfType<JsonObject>().FirstOrDefault() ?? [];
        JsonObject libraries = root["libraries"] as JsonObject ?? [];

        List<DepsLibrary> result = [];
        foreach ((string key, JsonNode? node) in target) {
            if (node is not JsonObject entry || key.LastIndexOf('/') <= 0) {
                continue;
            }
            JsonObject library = libraries[key] as JsonObject ?? [];
            string name = key[..key.LastIndexOf('/')];
            string type = DirectorySbomDocument.Text(library, "type") ?? "project";
            if (type == "runtimepack" && name.StartsWith(RuntimePackPrefix, StringComparison.Ordinal)) {
                name = name[RuntimePackPrefix.Length..];
            }
            List<string> files = [.. Assets(entry, "runtime", flatten: true), .. Assets(entry, "native", flatten: true),
                                  .. Assets(entry, "resources", flatten: false), .. Assets(entry, "runtimeTargets", flatten: false)];
            List<string> dependencies = [.. (entry["dependencies"] as JsonObject ?? [])
                .Select(d => d.Key + "/" + (d.Value is JsonValue v && v.TryGetValue(out string? version) ? version : ""))];
            result.Add(new DepsLibrary(key, name, key[(key.LastIndexOf('/') + 1)..], type, Sha512Hex(DirectorySbomDocument.Text(library, "sha512")),
                [.. files.Select(file => directory + file).Distinct(StringComparer.Ordinal)], dependencies));
        }
        return result;
    }

    /// <summary>
    /// Where an asset is in the output: its localPath when the file gives one; otherwise a runtime or native asset of a
    /// package is copied to the output root and other assets keep their relative path.
    /// </summary>
    private static IEnumerable<string> Assets(JsonObject entry, string section, bool flatten) {
        foreach ((string asset, JsonNode? details) in entry[section] as JsonObject ?? []) {
            string? localPath = DirectorySbomDocument.Text(details as JsonObject, "localPath");
            yield return localPath ?? (flatten && asset.Contains('/') ? asset[(asset.LastIndexOf('/') + 1)..] : asset);
        }
    }

    private static string? Sha512Hex(string? value) {
        const string prefix = "sha512-";
        if (value == null || !value.StartsWith(prefix, StringComparison.Ordinal)) {
            return null;
        }
        try {
            return Convert.ToHexStringLower(Convert.FromBase64String(value[prefix.Length..]));
        } catch (FormatException) {
            return null;
        }
    }

    /// <summary>The NuGet global packages folder: the given one, NUGET_PACKAGES, or ~/.nuget/packages.</summary>
    public static string PackagesFolder(string? configured) {
        return configured
               ?? Environment.GetEnvironmentVariable("NUGET_PACKAGES")
               ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".nuget", "packages");
    }

    /// <summary>
    /// The SHA-512 of a package as NuGet recorded it when it extracted the package into the global packages folder
    /// (<c>ID.VERSION.nupkg.sha512</c>). It is the digest a .deps.json gives for a package, used when the .deps.json
    /// gives none, as for runtime packs.
    /// </summary>
    /// <returns>The digest as lowercase hex, or null when the package or its digest file is not in the folder.</returns>
    public static string? PackageSha512(string packagesFolder, string name, string version) {
        string id = name.ToLowerInvariant();
        string lowerVersion = version.ToLowerInvariant();
        string file = Path.Combine(packagesFolder, id, lowerVersion, id + "." + lowerVersion + ".nupkg.sha512");
        return File.Exists(file) ? Sha512Hex("sha512-" + File.ReadAllText(file).Trim()) : null;
    }

    /// <summary>
    /// The producer (the package's authors) and license recorded in a package's .nuspec in the global packages folder.
    /// </summary>
    /// <returns>Nulls for what the .nuspec does not give, or when the package is not in the folder.</returns>
    public static (string? Producer, SbomLicense? License) PackageMetadata(string packagesFolder, string name, string version) {
        string id = name.ToLowerInvariant();
        string nuspec = Path.Combine(packagesFolder, id, version.ToLowerInvariant(), id + ".nuspec");
        if (!File.Exists(nuspec)) {
            return (null, null);
        }
        XElement? metadata;
        try {
            metadata = XDocument.Load(nuspec).Root?.Elements().FirstOrDefault(e => e.Name.LocalName == "metadata");
        } catch (System.Xml.XmlException) {
            return (null, null);
        }
        string? Value(string element) => metadata?.Elements().FirstOrDefault(e => e.Name.LocalName == element)?.Value.Trim() is { Length: > 0 } v ? v : null;
        XElement? licenseElement = metadata?.Elements().FirstOrDefault(e => e.Name.LocalName == "license");
        string? licenseUrl = Value("licenseUrl");
        SbomLicense? license = licenseElement?.Attribute("type")?.Value switch {
            "expression" when licenseElement.Value.Trim().Length > 0 => SbomLicense.Spdx(licenseElement.Value.Trim()),
            "file" => new SbomLicense(null, "License file " + licenseElement.Value.Trim() + " in the NuGet package",
                "https://www.nuget.org/packages/" + name + "/" + version + "/license"),
            _ => licenseUrl != null && !licenseUrl.Contains("aka.ms/deprecateLicenseUrl", StringComparison.OrdinalIgnoreCase)
                ? new SbomLicense(null, "License at " + licenseUrl, licenseUrl)
                : null
        };
        return (Value("authors"), license);
    }
}

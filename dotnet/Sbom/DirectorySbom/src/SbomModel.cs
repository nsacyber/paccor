using System.Text;
using System.Text.RegularExpressions;

namespace DirectorySbom;

/// <summary>
/// One file of the inventoried directory.
/// </summary>
/// <param name="Path">Path relative to the directory, with '/' separators.</param>
/// <param name="Hashes">CycloneDX algorithm name to lowercase hex digest.</param>
public sealed record SbomFile(string Path, IReadOnlyDictionary<string, string> Hashes) {
    /// <summary>
    /// Minimum elements unknown for this file. "producer" marks code of unknown provenance: no dependency graph or
    /// linked SBOM describes it, and it is not declared as the target's own.
    /// </summary>
    public IReadOnlyList<string> Unknown { get; init; } = [];
}

/// <summary>
/// The tool that generated an SBOM (SBOM Tool Name and SBOM Tool Version).
/// </summary>
public sealed record SbomTool(string Name, string Version);

/// <summary>
/// Another CycloneDX SBOM that describes a component in more detail, linked with a CycloneDX BOM-Link.
/// </summary>
/// <param name="Path">Where the linked SBOM is, relative to the inventoried directory or archive.</param>
/// <param name="BomLink"><c>urn:cdx:serial/version</c> of the linked SBOM.</param>
/// <param name="Hashes">Digests of the linked SBOM file: algorithm to lowercase hex.</param>
public sealed record SbomLink(string Path, string BomLink, IReadOnlyDictionary<string, string> Hashes);

/// <summary>
/// A component the target depends on or contains: a package from a dependency graph, or the root component of a linked
/// SBOM.
/// </summary>
/// <param name="BomRef">Unique reference within the SBOM.</param>
/// <param name="Type">CycloneDX component type, e.g. "library".</param>
/// <param name="Name">Name its producer gave it.</param>
/// <param name="Version">Version its producer gave it, if known.</param>
/// <param name="Purl">Package URL, if it has one.</param>
/// <param name="Producer">Organization that created it, if known.</param>
/// <param name="Licenses">Licenses under which it is available.</param>
/// <param name="Hashes">Digests of the component's own artifact (for a NuGet package, the .nupkg).</param>
/// <param name="FilePaths">Inventoried files that belong to it, nested under it in the SBOM.</param>
/// <param name="DependsOn">References of the components it depends on.</param>
/// <param name="Unknown">Minimum elements its producer did not provide and the SBOM author does not know, e.g.
/// "producer" or "license" (see <see cref="SbomProperties.Unknown"/>).</param>
/// <param name="Link">The SBOM that describes it further, if any.</param>
public sealed record SbomComponent(
    string BomRef,
    string Type,
    string Name,
    string? Version,
    string? Purl,
    string? Producer,
    IReadOnlyList<SbomLicense> Licenses,
    IReadOnlyDictionary<string, string> Hashes,
    IReadOnlyList<string> FilePaths,
    IReadOnlyList<string> DependsOn,
    IReadOnlyList<string> Unknown,
    SbomLink? Link = null);

/// <summary>
/// A license: an SPDX license expression (a single identifier such as "Apache-2.0" is one), or, where no identifier
/// exists, a name and where the full terms are.
/// </summary>
public sealed record SbomLicense(string? Expression, string? Name = null, string? Url = null) {
    public static SbomLicense Spdx(string expression) => new(expression);
}

/// <summary>
/// Names of the paccor properties SBOMs carry. Properties are CycloneDX's extension mechanism; these are namespaced
/// with "paccor:".
/// </summary>
public static class SbomProperties {
    /// <summary>
    /// Comma-separated minimum elements whose information is unknown to the SBOM author (for example "producer,license").
    /// paccor never withholds information, so anything not given is unknown.
    /// </summary>
    public const string Unknown = "paccor:sbom:unknown";

    /// <summary>On a component that links to another SBOM: the linked SBOM's path within the inventory.</summary>
    public const string BomPath = "paccor:sbom:bom-path";

    /// <summary>On the target component: comma-separated patterns of files the target itself provides.</summary>
    public const string FirstParty = "paccor:sbom:first-party";
}

/// <summary>
/// Glob patterns over '/'-separated relative paths: <c>*</c> matches within one path segment, <c>**</c> across
/// segments, <c>?</c> one character. A pattern without '/' matches a file name in any directory.
/// </summary>
public sealed class PathPatterns {
    private readonly List<Regex> regexes;

    /// <summary>The patterns as given, trimmed and without repeats.</summary>
    public IReadOnlyList<string> Patterns { get; }

    /// <exception cref="ArgumentException">A pattern is rooted or contains "..".</exception>
    public PathPatterns(IEnumerable<string> patterns) {
        Patterns = [.. patterns.Select(p => p.Trim()).Where(p => p.Length > 0).Distinct(StringComparer.Ordinal)];
        foreach (string pattern in Patterns) {
            if (pattern.StartsWith('/') || pattern.Contains('\\') || pattern.Split('/').Contains("..")) {
                throw new ArgumentException("Path pattern must be relative: " + pattern);
            }
        }
        regexes = [.. Patterns.Select(ToRegex)];
    }

    /// <summary>The patterns of a comma-separated property value.</summary>
    public static PathPatterns FromProperty(string? value) => new((value ?? "").Split(','));

    /// <summary>The property value that records these patterns.</summary>
    public string PropertyValue => string.Join(",", Patterns);

    /// <summary>True if the relative path matches a pattern.</summary>
    public bool Matches(string relativePath) => regexes.Any(regex => regex.IsMatch(relativePath));

    private static Regex ToRegex(string pattern) {
        string glob = pattern.Contains('/') ? pattern : "**/" + pattern;
        StringBuilder regex = new("^");
        for (int i = 0; i < glob.Length; i++) {
            char c = glob[i];
            if (c == '*' && i + 1 < glob.Length && glob[i + 1] == '*') {
                bool slashFollows = i + 2 < glob.Length && glob[i + 2] == '/';
                regex.Append(slashFollows ? "(?:.*/)?" : ".*");
                i += slashFollows ? 2 : 1;
            } else if (c == '*') {
                regex.Append("[^/]*");
            } else if (c == '?') {
                regex.Append("[^/]");
            } else {
                regex.Append(Regex.Escape(c.ToString()));
            }
        }
        return new Regex(regex.Append('$').ToString(),
            RegexOptions.CultureInvariant);
    }
}

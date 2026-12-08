namespace DirectorySbom;

/// <summary>
/// Paths an SBOM deliberately leaves out of the inventory, such as configuration an operator edits or output a tool
/// writes beside itself. The patterns are part of the signed SBOM, so only the publisher decides them. A file that can
/// run (assemblies, native libraries, Java archives, scripts, .deps.json and .runtimeconfig.json) is never excluded: if a pattern
/// matches one on disk, verification fails.
/// </summary>
public sealed class SbomExclusions {
    /// <summary>SBOM property (on metadata.component) holding comma-separated exclusion patterns.</summary>
    public const string Property = "paccor:sbom:exclude";

    private static readonly string[] CodeSuffixes = [
        ".dll", ".exe", ".so", ".dylib", ".sh", ".bash", ".ps1", ".psm1", ".psd1", ".bat", ".cmd", ".py", ".pl",
        ".jar", ".deps.json", ".runtimeconfig.json"
    ];

    private readonly PathPatterns patterns;

    /// <summary>The patterns as given.</summary>
    public IReadOnlyList<string> Patterns => patterns.Patterns;

    /// <param name="patterns">Glob patterns (see <see cref="PathPatterns"/>).</param>
    /// <exception cref="ArgumentException">A pattern is rooted or contains "..".</exception>
    public SbomExclusions(IEnumerable<string> patterns) {
        this.patterns = new PathPatterns(patterns);
    }

    /// <summary>The exclusions an SBOM declares.</summary>
    public static SbomExclusions From(DirectorySbomDocument sbom) {
        return new SbomExclusions(PathPatterns.FromProperty(sbom.Properties.GetValueOrDefault(Property)).Patterns);
    }

    /// <summary>True if the relative path matches a pattern.</summary>
    public bool Matches(string relativePath) => patterns.Matches(relativePath);

    /// <summary>True if the file can run or decides what runs, so it must always be verified.</summary>
    public static bool IsCode(string relativePath) {
        return CodeSuffixes.Any(suffix => relativePath.EndsWith(suffix, StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>The property value to write into an SBOM.</summary>
    public string PropertyValue => patterns.PropertyValue;
}

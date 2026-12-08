using System.Reflection;
using DirectorySbom;

namespace SbomTools;

/// <summary>
/// "--option value" parsing shared by the SBOM tools (linked into each tool project). Exit codes: 0 success,
/// 1 verification or I/O failure, 2 usage error.
/// </summary>
internal sealed class ToolOptions {
    private readonly Dictionary<string, List<string>> values;

    private ToolOptions(Dictionary<string, List<string>> values) {
        this.values = values;
    }

    /// <param name="args">Arguments after the command name.</param>
    /// <param name="repeatable">Options that may be given more than once.</param>
    /// <param name="usage">Appended to parse errors.</param>
    /// <param name="flags">Options that take no value.</param>
    /// <exception cref="ArgumentException">An argument is not "--option value", or a single option is repeated.</exception>
    internal static ToolOptions Parse(string[] args, IReadOnlySet<string> repeatable, string usage, IReadOnlySet<string>? flags = null) {
        Dictionary<string, List<string>> options = new(StringComparer.Ordinal);
        for (int i = 0; i < args.Length; i++) {
            string? flag = args[i].StartsWith("--", StringComparison.Ordinal) ? args[i][2..] : null;
            if (flag != null && flags?.Contains(flag) == true) {
                options[flag] = ["true"];
                continue;
            }
            if (flag == null || i + 1 >= args.Length) {
                throw new ArgumentException("Expected --option value, got: " + args[i] + "\n" + usage);
            }
            string key = flag;
            if (!options.TryGetValue(key, out List<string>? list)) {
                options[key] = list = [];
            } else if (!repeatable.Contains(key)) {
                throw new ArgumentException("--" + key + " may be given only once.");
            }
            list.Add(args[++i]);
        }
        return new ToolOptions(options);
    }

    internal string Required(string key) {
        return Optional(key) ?? throw new ArgumentException("--" + key + " is required.");
    }

    internal string? Optional(string key) {
        return values.TryGetValue(key, out List<string>? list) ? list[0] : null;
    }

    internal bool Flag(string key) => values.ContainsKey(key);

    internal IReadOnlyList<string> All(string key) {
        return values.TryGetValue(key, out List<string>? list) ? list : [];
    }

    /// <returns>The --digest values without repeats, or null when none was given.</returns>
    /// <exception cref="ArgumentException">A value is not an algorithm the library can compute.</exception>
    internal List<string>? Digests() {
        if (!values.TryGetValue("digest", out List<string>? list)) {
            return null;
        }
        foreach (string unknown in list.Where(value => !DigestAlgorithms.IsComputable(value))) {
            throw new ArgumentException("Unsupported --digest " + unknown + "; use one of SHA-256, SHA-384, SHA-512, SHA3-256, SHA3-384, SHA3-512.");
        }
        return [.. list.Distinct(StringComparer.Ordinal)];
    }

    internal SbomPolicy KeyExpiry() {
        return Enum.TryParse(Optional("key-expiry") ?? "INFORMATIONAL", ignoreCase: true, out SbomPolicy parsed)
            ? parsed : throw new ArgumentException("--key-expiry must be ignored, informational or enforced.");
    }

    /// <summary>
    /// Adds the options every generate command shares: --producer, --author, --license and --nuget-packages, and the
    /// SBOM already at <paramref name="output"/>, whose next version this becomes when it is for the same component.
    /// </summary>
    internal SbomMetadata WithCommon(SbomMetadata metadata, string output, string toolName) {
        return metadata with {
            Producer = Optional("producer"),
            Author = Optional("author"),
            License = Optional("license"),
            NuGetPackages = Optional("nuget-packages"),
            Tool = SbomGenerator.ToolOf(Assembly.GetEntryAssembly() ?? typeof(ToolOptions).Assembly, toolName),
            Previous = Existing(output)
        };
    }

    private static DirectorySbomDocument? Existing(string path) {
        try {
            return File.Exists(path) ? DirectorySbomDocument.Parse(File.ReadAllBytes(path)) : null;
        } catch (SbomFormatException) {
            return null;
        }
    }

    /// <summary>
    /// Report code of unknown provenance (no dependency graph or linked SBOM describes it, and it is not declared the
    /// target's own); with --require-complete it is an error, before anything is written.
    /// </summary>
    internal void CheckCoverage(DirectorySbomDocument sbom) {
        List<string> unknown = [.. sbom.Files.Where(f => f.Unknown.Contains("producer")).Select(f => f.Path)];
        foreach (string path in unknown) {
            Console.Error.WriteLine("Warning: unknown provenance (not in any dependency graph or linked SBOM, and not --first-party): " + path);
        }
        if (unknown.Count > 0 && Flag("require-complete")) {
            throw new ArgumentException(unknown.Count + " code file(s) have unknown provenance; describe them or declare them with --first-party.");
        }
    }

    /// <summary>One line describing a generated SBOM.</summary>
    internal static string Summary(string output, DirectorySbomDocument sbom) {
        return $"Wrote {output} (version {sbom.Version}; {sbom.Files.Count} files, {sbom.Components.Count} components, "
               + $"dependency graph {sbom.DependencyCompleteness}).";
    }

    /// <summary>Run a command, mapping exceptions to the exit codes above.</summary>
    internal static int Run(Func<int> command) {
        try {
            return command();
        } catch (ArgumentException e) {
            Console.Error.WriteLine(e.Message);
            return 2;
        } catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidDataException) {
            Console.Error.WriteLine(e.Message);
            return 1;
        }
    }

    /// <summary>Print notes and failures of a verification; return its exit code.</summary>
    internal static int Report(IEnumerable<string> notes, IReadOnlyCollection<string> failures, string success) {
        foreach (string note in notes) {
            Console.WriteLine("Note: " + note);
        }
        foreach (string failure in failures) {
            Console.Error.WriteLine("FAILED: " + failure);
        }
        if (failures.Count > 0) {
            return 1;
        }
        Console.WriteLine(success);
        return 0;
    }
}

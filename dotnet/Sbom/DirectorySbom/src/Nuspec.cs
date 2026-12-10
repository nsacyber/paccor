using System.IO.Compression;
using System.Xml;
using System.Xml.Linq;

namespace DirectorySbom;

/// <summary>
/// What an SBOM records from a NuGet package's <c>.nuspec</c>: its producer (the authors), its license, and the IDs of
/// the packages it depends on.
/// </summary>
/// <param name="Authors">The authors, as written; null when not given.</param>
/// <param name="License">The license; null when the .nuspec gives none.</param>
/// <param name="DependencyIds">IDs of the packages it depends on, across every target framework group.</param>
internal sealed record Nuspec(string? Authors, SbomLicense? License, IReadOnlySet<string> DependencyIds) {
    /// <param name="stream">The .nuspec.</param>
    /// <param name="id">Package ID, for the address of a license file.</param>
    /// <param name="version">Package version, likewise.</param>
    /// <returns>Null when the .nuspec is not valid XML.</returns>
    public static Nuspec? Read(Stream stream, string id, string version) {
        XElement? metadata;
        try {
            metadata = XDocument.Load(stream).Root?.Elements().FirstOrDefault(e => e.Name.LocalName == "metadata");
        } catch (XmlException) {
            return null;
        }
        string? Value(string element) => metadata?.Elements().FirstOrDefault(e => e.Name.LocalName == element)?.Value.Trim() is { Length: > 0 } v ? v : null;
        XElement? licenseElement = metadata?.Elements().FirstOrDefault(e => e.Name.LocalName == "license");
        string? licenseUrl = Value("licenseUrl");
        SbomLicense? license = licenseElement?.Attribute("type")?.Value switch {
            "expression" when licenseElement.Value.Trim().Length > 0 => SbomLicense.Spdx(licenseElement.Value.Trim()),
            "file" => new SbomLicense(null, "License file " + licenseElement.Value.Trim() + " in the NuGet package",
                "https://www.nuget.org/packages/" + id + "/" + version + "/license"),
            _ => licenseUrl != null && !licenseUrl.Contains("aka.ms/deprecateLicenseUrl", StringComparison.OrdinalIgnoreCase)
                ? new SbomLicense(null, "License at " + licenseUrl, licenseUrl)
                : null
        };
        HashSet<string> dependencies = new(metadata?.Elements().Where(e => e.Name.LocalName == "dependencies")
            .SelectMany(e => e.Descendants().Where(d => d.Name.LocalName == "dependency"))
            .Select(d => d.Attribute("id")?.Value.Trim())
            .OfType<string>()
            .Where(dependency => dependency.Length > 0) ?? [], StringComparer.OrdinalIgnoreCase);
        return new Nuspec(Value("authors"), license, dependencies);
    }

    /// <summary>
    /// The .nuspec at the root of a .nupkg.
    /// </summary>
    /// <returns>Null when the package has no readable .nuspec.</returns>
    public static Nuspec? FromPackage(string nupkg, string id, string version) {
        try {
            using ZipArchive zip = ZipFile.OpenRead(nupkg);
            ZipArchiveEntry? entry = zip.Entries.FirstOrDefault(e => !e.FullName.Contains('/') && e.FullName.EndsWith(".nuspec", StringComparison.OrdinalIgnoreCase));
            if (entry == null) {
                return null;
            }
            using Stream stream = entry.Open();
            return Read(stream, id, version);
        } catch (InvalidDataException) {
            return null;
        }
    }
}

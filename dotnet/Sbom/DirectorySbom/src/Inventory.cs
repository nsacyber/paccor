using System.IO.Compression;

namespace DirectorySbom;

/// <summary>
/// One file of an inventory: a file in a directory or an entry in an archive.
/// </summary>
/// <param name="Path">Relative path with '/' separators.</param>
/// <param name="Location">Where it is, for messages: a full path, or "archive!/entry".</param>
/// <param name="Open">Opens the content for reading.</param>
public sealed record InventoryEntry(string Path, string Location, Func<Stream> Open);

/// <summary>
/// The files an SBOM inventories: those of a directory tree (links refused), or the entries of a zip-format archive
/// (zip, jar, nupkg). Packages in other formats (rpm, deb) are extracted first with the platform's tools and inventoried
/// as a directory.
/// </summary>
public static class Inventory {
    /// <param name="directory">The directory.</param>
    /// <param name="excluded">Relative paths to leave out, such as an SBOM and its signature.</param>
    /// <param name="links">When given, symbolic links are recorded here instead of refused (see <see cref="DirectoryInventory.List"/>).</param>
    public static IReadOnlyList<InventoryEntry> FromDirectory(string directory, IEnumerable<string> excluded, List<string>? links = null) {
        return [.. DirectoryInventory.List(directory, excluded, links).Select(path => {
            string fullPath = DirectoryInventory.FullPath(directory, path);
            return new InventoryEntry(path, fullPath, () => File.OpenRead(fullPath));
        })];
    }

    /// <summary>True if the file is a zip-format archive (by its signature, not its extension).</summary>
    public static bool IsZip(string path) {
        using FileStream stream = File.OpenRead(path);
        Span<byte> magic = stackalloc byte[4];
        return stream.Read(magic) == 4 && magic[0] == 'P' && magic[1] == 'K' && magic[2] == 3 && magic[3] == 4;
    }

    /// <param name="archive">A zip-format archive.</param>
    /// <exception cref="InvalidDataException">An entry name cannot be represented, or occurs twice.</exception>
    public static IReadOnlyList<InventoryEntry> FromZip(string archive) {
        using ZipArchive zip = ZipFile.OpenRead(archive);
        HashSet<string> seen = new(StringComparer.Ordinal);
        List<InventoryEntry> entries = [];
        foreach (ZipArchiveEntry entry in zip.Entries.Where(e => !e.FullName.EndsWith('/'))) {
            string path = entry.FullName;
            if (!DirectorySbomDocument.IsSafeRelativePath(path)) {
                throw new InvalidDataException("Archive entry cannot be represented in an SBOM: " + path);
            }
            if (!seen.Add(path)) {
                throw new InvalidDataException("Archive entry occurs twice: " + path);
            }
            string name = path;
            entries.Add(new InventoryEntry(path, archive + "!/" + path, () => OpenEntry(archive, name)));
        }
        entries.Sort((a, b) => string.CompareOrdinal(a.Path, b.Path));
        return entries;
    }

    /// <summary>Copies the entry out so the archive is not held open between reads.</summary>
    private static Stream OpenEntry(string archive, string name) {
        using ZipArchive zip = ZipFile.OpenRead(archive);
        ZipArchiveEntry entry = zip.GetEntry(name) ?? throw new FileNotFoundException("Archive entry disappeared: " + name);
        MemoryStream copy = new();
        using (Stream source = entry.Open()) {
            source.CopyTo(copy);
        }
        copy.Position = 0;
        return copy;
    }
}

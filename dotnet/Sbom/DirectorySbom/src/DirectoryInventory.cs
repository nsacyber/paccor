namespace DirectorySbom;

/// <summary>
/// Lists the regular files of a directory tree as '/'-separated relative paths. Symbolic links and other reparse
/// points are refused rather than followed, because a link would let the hashed file differ from the one later used.
/// </summary>
public static class DirectoryInventory {
    /// <param name="directory">The directory to list.</param>
    /// <param name="excluded">Relative paths to leave out, such as the SBOM and its signature.</param>
    /// <param name="links">When given, symbolic links (as an extracted package holds) are recorded here as
    /// "path -> target" instead of refused. They are never followed.</param>
    /// <returns>Relative paths in ordinal order.</returns>
    /// <exception cref="InvalidDataException">The tree contains a link (and <paramref name="links"/> is null) or a path
    /// that cannot be represented.</exception>
    public static IReadOnlyList<string> List(string directory, IEnumerable<string> excluded, List<string>? links = null) {
        DirectoryInfo root = new(directory);
        if (!root.Exists) {
            throw new DirectoryNotFoundException("Directory not found: " + directory);
        }
        if (root.LinkTarget != null) {
            throw new InvalidDataException("The directory is a link: " + directory);
        }
        HashSet<string> skip = new(excluded, StringComparer.Ordinal);
        List<string> files = [];
        Walk(root, "", skip, files, links);
        files.Sort(StringComparer.Ordinal);
        links?.Sort(StringComparer.Ordinal);
        return files;
    }

    private static void Walk(DirectoryInfo current, string prefix, HashSet<string> skip, List<string> files, List<string>? links) {
        foreach (FileSystemInfo entry in current.EnumerateFileSystemInfos("*", new EnumerationOptions {
                     RecurseSubdirectories = false, AttributesToSkip = 0, IgnoreInaccessible = false, ReturnSpecialDirectories = false })) {
            string relative = prefix + entry.Name;
            if (entry.LinkTarget != null || entry.Attributes.HasFlag(FileAttributes.ReparsePoint)) {
                if (links == null || entry.LinkTarget == null) {
                    throw new InvalidDataException("Links are not allowed in a verified directory: " + relative);
                }
                links.Add(relative + " -> " + entry.LinkTarget);
                continue;
            }
            if (!DirectorySbomDocument.IsSafeRelativePath(relative)) {
                throw new InvalidDataException("File name cannot be represented in an SBOM: " + relative);
            }
            if (entry is DirectoryInfo directory) {
                Walk(directory, relative + "/", skip, files, links);
            } else if (!skip.Contains(relative)) {
                files.Add(relative);
            }
        }
    }

    /// <param name="directory">The directory.</param>
    /// <param name="relativePath">A '/'-separated relative path inside it.</param>
    /// <returns>The full path on this platform.</returns>
    public static string FullPath(string directory, string relativePath) {
        return Path.GetFullPath(Path.Combine([directory, .. relativePath.Split('/')]));
    }
}

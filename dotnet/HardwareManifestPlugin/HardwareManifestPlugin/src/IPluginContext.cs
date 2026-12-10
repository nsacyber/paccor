namespace HardwareManifestPlugin {
    /// <summary>
    /// What the host knows about the directory a plugin was loaded from. A host that verifies plugins against a signed
    /// SBOM loads them from verified bytes, so <c>Assembly.Location</c> is empty; plugins that ship extra files (such as
    /// scripts) find them through this context instead, and read them through <see cref="ReadVerifiedFile"/> so the
    /// bytes they use are the bytes that were verified.
    /// </summary>
    public interface IPluginContext {
        /// <summary>
        /// Full path of the plugin's directory.
        /// </summary>
        string PluginDirectory {
            get;
        }

        /// <summary>
        /// True if the directory was verified against a signed SBOM before the plugin was loaded.
        /// </summary>
        bool Verified {
            get;
        }

        /// <summary>
        /// Name of the digest algorithm in <see cref="FileDigests"/>, e.g. "SHA-384". Empty when not verified.
        /// </summary>
        string DigestAlgorithm {
            get;
        }

        /// <summary>
        /// Relative path (with '/' separators) to lowercase hex digest of every file in the plugin directory, as
        /// verified. Empty when not verified.
        /// </summary>
        IReadOnlyDictionary<string, string> FileDigests {
            get;
        }

        /// <summary>
        /// Read a file of the plugin directory. When <see cref="Verified"/>, the file is read once, hashed, and
        /// returned only if it still matches its verified digest.
        /// </summary>
        /// <param name="relativePath">Path relative to the plugin directory, with '/' separators.</param>
        /// <returns>The file's bytes.</returns>
        /// <exception cref="FileNotFoundException">The path is not one of the plugin's files.</exception>
        /// <exception cref="InvalidDataException">The file changed after verification.</exception>
        byte[] ReadVerifiedFile(string relativePath);
    }
}

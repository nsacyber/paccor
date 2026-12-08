using DirectorySbom;
using HardwareManifestPlugin;
using System.Security.Cryptography;

namespace HardwareManifestPluginManager {
    /// <summary>
    /// The context given to a plugin. For a verified bundle, files are re-read and re-hashed on every read.
    /// </summary>
    internal sealed class PluginContext : IPluginContext {
        private readonly IReadOnlyDictionary<string, (string Algorithm, string Digest)> expected;

        public string PluginDirectory { get; }
        public bool Verified { get; }
        public string DigestAlgorithm { get; }
        public IReadOnlyDictionary<string, string> FileDigests { get; }

        private PluginContext(string directory, bool verified, string digestAlgorithm,
                              IReadOnlyDictionary<string, (string, string)> expected) {
            PluginDirectory = Path.GetFullPath(directory);
            Verified = verified;
            DigestAlgorithm = digestAlgorithm;
            this.expected = expected;
            FileDigests = digestAlgorithm.Length == 0
                ? new Dictionary<string, string>()
                : expected.ToDictionary(e => e.Key, e => e.Value.Item2, StringComparer.Ordinal);
        }

        /// <summary>A context for a bundle that passed verification.</summary>
        internal static PluginContext ForVerified(string directory, DirectoryVerification verification, IReadOnlyList<string> acceptedDigests) {
            Dictionary<string, (string, string)> expected = verification.Files.ToDictionary(
                file => file.Key,
                file => {
                    string algorithm = acceptedDigests.First(file.Value.Digests.ContainsKey);
                    return (algorithm, file.Value.Digests[algorithm]);
                },
                StringComparer.Ordinal);
            return new PluginContext(directory, true, verification.DigestAlgorithm, expected);
        }

        /// <summary>A context for a plugin loaded without verification.</summary>
        internal static PluginContext ForUnverified(string directory) {
            return new PluginContext(directory, false, "", new Dictionary<string, (string, string)>());
        }

        public byte[] ReadVerifiedFile(string relativePath) {
            if (!DirectorySbomDocument.IsSafeRelativePath(relativePath)) {
                throw new FileNotFoundException("Not a relative path inside the plugin directory: " + relativePath);
            }
            string fullPath = DirectoryInventory.FullPath(PluginDirectory, relativePath);
            if (!Verified) {
                return File.ReadAllBytes(fullPath);
            }
            if (!expected.TryGetValue(relativePath, out (string Algorithm, string Digest) entry)) {
                throw new FileNotFoundException("Not a verified file of the plugin: " + relativePath);
            }
            byte[] content = File.ReadAllBytes(fullPath);
            string actual = DirectorySbom.DigestAlgorithms.Compute(entry.Algorithm, content);
            if (!CryptographicOperations.FixedTimeEquals(Convert.FromHexString(actual), Convert.FromHexString(entry.Digest))) {
                throw new InvalidDataException("The plugin file " + relativePath + " changed after it was verified.");
            }
            return content;
        }

        /// <summary>Re-hash a file before it is used from its path (native libraries).</summary>
        internal bool StillMatches(string fullPath) {
            string relative = Path.GetRelativePath(PluginDirectory, fullPath).Replace(Path.DirectorySeparatorChar, '/');
            try {
                ReadVerifiedFile(relative);
                return true;
            } catch (Exception e) when (e is IOException or UnauthorizedAccessException) {
                return false;
            }
        }

        /// <summary>Whether a full path is one of the verified files.</summary>
        internal bool IsVerifiedFile(string fullPath) {
            string relative = Path.GetRelativePath(PluginDirectory, Path.GetFullPath(fullPath)).Replace(Path.DirectorySeparatorChar, '/');
            return expected.ContainsKey(relative);
        }
    }
}

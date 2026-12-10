using DirectorySbom;
using HardwareManifestPlugin;

namespace HardwareManifestPluginManager {
    /// <summary>
    /// How plugins are found and checked.
    /// </summary>
    public sealed record PluginLoadOptions {
        /// <summary>Plugin names to load (the names the plugins report).</summary>
        public IReadOnlyList<string> Names { get; init; } = [];

        /// <summary>
        /// IGNORED loads bundles and loose DLLs without verification. INFORMATIONAL (the default) verifies every
        /// bundle, reports what ENFORCED would reject, and still loads it. ENFORCED loads only verified bundles.
        /// </summary>
        public SbomPolicy Policy { get; init; } = SbomPolicy.INFORMATIONAL;

        /// <summary>How an expired signing key is treated. INFORMATIONAL by default.</summary>
        public SbomPolicy KeyExpiry { get; init; } = SbomPolicy.INFORMATIONAL;

        /// <summary>Accepted file digest algorithms (CycloneDX names), highest priority first.</summary>
        public IReadOnlyList<string> AcceptedDigests { get; init; } = DigestAlgorithms.DefaultAccepted;

        /// <summary>Directory of plugin bundles (and, unless ENFORCED, loose plugin DLLs).</summary>
        public string PluginsPath { get; init; } = HardwareManifestPluginManagerUtils.PluginsPath;

        /// <summary>Directory of trusted OpenPGP public keys.</summary>
        public string TrustPath { get; init; } = HardwareManifestPluginManagerUtils.TrustPath;
    }

    /// <summary>
    /// A plugin that was loaded, and what produced it.
    /// </summary>
    /// <param name="Plugin">The initialized plugin.</param>
    /// <param name="Name">The plugin's name.</param>
    /// <param name="Directory">The bundle directory, or the loose DLL's path.</param>
    /// <param name="Verified">True if the bundle passed SBOM verification.</param>
    /// <param name="Version">Package version from the SBOM, if any.</param>
    /// <param name="Supplier">Supplier from the SBOM, if any.</param>
    /// <param name="SignerFingerprint">Fingerprint of the key that signed the SBOM, if verified.</param>
    /// <param name="SbomSerialNumber">The SBOM's serial number, if any.</param>
    /// <param name="SbomSha256">SHA-256 of the SBOM bytes, if any.</param>
    /// <param name="DigestAlgorithm">Algorithm of <paramref name="FileDigests"/>.</param>
    /// <param name="FileDigests">Relative path to digest of each verified file.</param>
    /// <param name="Findings">What ENFORCED would have rejected, when the plugin was loaded anyway.</param>
    public sealed record LoadedPlugin(
        IHardwareManifestPlugin Plugin,
        string Name,
        string Directory,
        bool Verified,
        string? Version,
        string? Supplier,
        string? SignerFingerprint,
        string? SbomSerialNumber,
        string? SbomSha256,
        string DigestAlgorithm,
        IReadOnlyDictionary<string, string> FileDigests,
        IReadOnlyList<string> Findings);

    /// <summary>
    /// A requested plugin that was not loaded.
    /// </summary>
    /// <param name="Name">The requested name.</param>
    /// <param name="Reasons">Why: not found, or each problem found with the bundles that declared the name.</param>
    public sealed record MissingPlugin(string Name, IReadOnlyList<string> Reasons);

    /// <summary>
    /// Outcome of loading plugins.
    /// </summary>
    /// <param name="Loaded">Plugins loaded, in request order.</param>
    /// <param name="Missing">Requested plugins that were not loaded; the caller decides whether that is fatal.</param>
    /// <param name="Findings">Problems with bundles and DLLs that were not requested or could not be read.</param>
    public sealed record PluginLoadResult(IReadOnlyList<LoadedPlugin> Loaded, IReadOnlyList<MissingPlugin> Missing, IReadOnlyList<string> Findings);

    /// <summary>
    /// Properties a plugin bundle's SBOM declares on its <c>metadata.component</c>.
    /// </summary>
    public static class PluginSbomProperties {
        public const string Name = "paccor:plugin:name";
        public const string EntryAssembly = "paccor:plugin:entryAssembly";
        public const string EntryType = "paccor:plugin:entryType";
        public const string InterfaceVersion = "paccor:plugin:interfaceVersion";
    }
}

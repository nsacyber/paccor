using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Security;

namespace DirectorySbom;

/// <summary>
/// Digest algorithms by their CycloneDX names. Every algorithm here can be computed on every platform (SHA-3 comes
/// from BouncyCastle, since .NET's SHA-3 depends on the operating system). MD5 and SHA-1 are deliberately absent:
/// a digest with an algorithm this table does not know is ignored, so it can neither satisfy nor fail verification.
/// </summary>
public static class DigestAlgorithms {
    public const string Sha256 = "SHA-256";
    public const string Sha384 = "SHA-384";
    public const string Sha512 = "SHA-512";
    public const string Sha3_256 = "SHA3-256";
    public const string Sha3_384 = "SHA3-384";
    public const string Sha3_512 = "SHA3-512";

    private static readonly Dictionary<string, string> BouncyCastleNames = new(StringComparer.Ordinal) {
        [Sha256] = "SHA-256",
        [Sha384] = "SHA-384",
        [Sha512] = "SHA-512",
        [Sha3_256] = "SHA3-256",
        [Sha3_384] = "SHA3-384",
        [Sha3_512] = "SHA3-512"
    };

    /// <summary>
    /// Accepted by default, in priority order. A file needs at least one of these in the SBOM.
    /// </summary>
    public static readonly IReadOnlyList<string> DefaultAccepted = [Sha384, Sha512, Sha3_384, Sha3_512];

    /// <summary>
    /// The algorithm the generator writes by default.
    /// </summary>
    public const string DefaultGenerated = Sha384;

    /// <param name="name">A CycloneDX hash algorithm name.</param>
    /// <returns>True if this library can compute it.</returns>
    public static bool IsComputable(string name) => BouncyCastleNames.ContainsKey(name);

    /// <param name="name">A CycloneDX hash algorithm name this library can compute.</param>
    /// <param name="data">The bytes to hash.</param>
    /// <returns>The digest as lowercase hex.</returns>
    public static string Compute(string name, byte[] data) {
        return Compute(name, new MemoryStream(data, writable: false));
    }

    /// <summary>Hash a stream to its end without holding it in memory.</summary>
    /// <returns>The digest as lowercase hex.</returns>
    public static string Compute(string name, Stream data) {
        return ComputeAll([name], data)[name];
    }

    /// <summary>Hash a stream once with several algorithms.</summary>
    /// <returns>Algorithm to lowercase hex digest.</returns>
    public static IReadOnlyDictionary<string, string> ComputeAll(IReadOnlyCollection<string> names, Stream data) {
        Dictionary<string, IDigest> digests = new(StringComparer.Ordinal);
        foreach (string name in names.Distinct(StringComparer.Ordinal)) {
            if (!BouncyCastleNames.TryGetValue(name, out string? bcName)) {
                throw new ArgumentException("Unsupported digest algorithm: " + name, nameof(names));
            }
            digests[name] = DigestUtilities.GetDigest(bcName);
        }
        byte[] buffer = new byte[81920];
        int read;
        while ((read = data.Read(buffer, 0, buffer.Length)) > 0) {
            foreach (IDigest digest in digests.Values) {
                digest.BlockUpdate(buffer, 0, read);
            }
        }
        return digests.ToDictionary(entry => entry.Key, entry => {
            byte[] output = new byte[entry.Value.GetDigestSize()];
            entry.Value.DoFinal(output, 0);
            return Convert.ToHexStringLower(output);
        }, StringComparer.Ordinal);
    }
}

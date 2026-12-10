using System.Security.Cryptography;

namespace DirectorySbom;

/// <summary>
/// Options for <see cref="DirectoryVerifier.Verify"/>.
/// </summary>
public sealed record DirectoryVerificationOptions {
    /// <summary>
    /// Accepted digest algorithms (CycloneDX names). Each file must have at least one of them in the SBOM, computed
    /// and matching. Every name must be one this library can compute.
    /// </summary>
    public IReadOnlyList<string> AcceptedDigests { get; init; } = DigestAlgorithms.DefaultAccepted;

    /// <summary>How an expired signing key is treated. INFORMATIONAL by default.</summary>
    public SbomPolicy KeyExpiry { get; init; } = SbomPolicy.INFORMATIONAL;

    /// <summary>
    /// When false (the default), the SBOM is not parsed unless its signature is valid. Set it to collect every
    /// finding, as an INFORMATIONAL policy does.
    /// </summary>
    public bool ContinueAfterSignatureFailure { get; init; }

    /// <summary>File name of the SBOM in the directory; its signature has <see cref="DirectoryVerifier.SignatureSuffix"/> appended.</summary>
    public string SbomFileName { get; init; } = DirectoryVerifier.DefaultSbomFileName;

    /// <summary>The time key expiry is evaluated at; now by default.</summary>
    public DateTimeOffset? Now { get; init; }

    /// <summary>
    /// Called with the parsed SBOM before any file is read. Return false to stop there (for example, a plugin bundle
    /// nobody asked for), which skips the cost of hashing the directory. The result then has <c>Skipped</c> set.
    /// </summary>
    public Func<DirectorySbomDocument, bool>? VerifyFilesOf { get; init; }

    /// <summary>
    /// Which verified files keep their bytes in the result (for example only assemblies that will be loaded from
    /// memory). All files keep them when null.
    /// </summary>
    public Func<string, bool>? RetainContent { get; init; }
}

/// <summary>
/// A file whose digests were computed during verification.
/// </summary>
/// <param name="Path">Relative path with '/' separators.</param>
/// <param name="FullPath">Path on this platform.</param>
/// <param name="Digests">Computed digests: algorithm to lowercase hex. Holds every accepted algorithm the SBOM gave.</param>
/// <param name="Content">The bytes that were hashed, or empty when the options did not retain them.</param>
public sealed record VerifiedFile(string Path, string FullPath, IReadOnlyDictionary<string, string> Digests, byte[] Content);

/// <summary>
/// Outcome of verifying a directory against its SBOM.
/// </summary>
/// <param name="Ok">True if the signature is valid and every file matches the SBOM exactly.</param>
/// <param name="Failures">Every reason the directory would be rejected.</param>
/// <param name="Notes">Findings that do not reject under the configured options.</param>
/// <param name="Sbom">The parsed SBOM, when it could be read.</param>
/// <param name="Signature">The signature check, when there was a signature.</param>
/// <param name="SbomSha256">SHA-256 of the SBOM bytes as lowercase hex, for logging which SBOM was used.</param>
/// <param name="Files">The files that were hashed, by relative path.</param>
/// <param name="DigestAlgorithm">The highest-priority accepted algorithm verified for every file, or "" if there is none.</param>
/// <param name="Skipped">True if <see cref="DirectoryVerificationOptions.VerifyFilesOf"/> stopped verification after the SBOM was read.</param>
public sealed record DirectoryVerification(
    bool Ok,
    IReadOnlyList<string> Failures,
    IReadOnlyList<string> Notes,
    DirectorySbomDocument? Sbom,
    SignatureCheck? Signature,
    string SbomSha256,
    IReadOnlyDictionary<string, VerifiedFile> Files,
    string DigestAlgorithm,
    bool Skipped = false);

/// <summary>
/// Verifies a directory against <c>plugin.cdx.json</c> and its detached OpenPGP signature <c>plugin.cdx.json.asc</c>:
/// the signature must come from a key in the trust store and cover the exact SBOM bytes, the set of files in the
/// directory must equal the SBOM's file set (no extra and no missing files), and each file's fresh digests must
/// match. A file needs at least one accepted digest, and every digest the verifier can compute must match.
/// </summary>
public static class DirectoryVerifier {
    public const string DefaultSbomFileName = "plugin.cdx.json";
    public const string SignatureSuffix = ".asc";

    public static DirectoryVerification Verify(string directory, OpenPgpTrustStore trust, DirectoryVerificationOptions? options = null) {
        DirectoryVerificationOptions opts = Validated(options);
        string sbomPath = Path.Combine(directory, opts.SbomFileName);
        return VerifySigned(sbomPath, trust, opts, sbom => Inventory.FromDirectory(directory, [opts.SbomFileName, opts.SbomFileName + SignatureSuffix]),
            (_, _, _) => { });
    }

    internal static DirectoryVerificationOptions Validated(DirectoryVerificationOptions? options) {
        DirectoryVerificationOptions opts = options ?? new DirectoryVerificationOptions();
        foreach (string algorithm in opts.AcceptedDigests.Where(a => !DigestAlgorithms.IsComputable(a))) {
            throw new ArgumentException("Accepted digest algorithm cannot be computed: " + algorithm, nameof(options));
        }
        return opts;
    }

    /// <summary>
    /// The steps every signed SBOM goes through: signature over the exact bytes (before parsing), strict parse, then
    /// the inventory comparison. <paramref name="checkSbom"/> adds checks of the parsed SBOM itself (for example the
    /// artifact digest).
    /// </summary>
    internal static DirectoryVerification VerifySigned(string sbomPath, OpenPgpTrustStore trust, DirectoryVerificationOptions opts,
                                                       Func<DirectorySbomDocument, IReadOnlyList<InventoryEntry>> inventory,
                                                       Action<DirectorySbomDocument, List<string>, List<string>> checkSbom) {
        List<string> failures = [];
        List<string> notes = [.. trust.LoadNotes];
        Dictionary<string, VerifiedFile> verified = new(StringComparer.Ordinal);
        string signaturePath = sbomPath + SignatureSuffix;

        if (!File.Exists(sbomPath)) {
            return new DirectoryVerification(false, ["No SBOM (" + Path.GetFileName(sbomPath) + ") was found."], notes, null, null, "", verified, "");
        }
        byte[] sbomBytes = File.ReadAllBytes(sbomPath);
        string sbomSha256 = Convert.ToHexStringLower(SHA256.HashData(sbomBytes));

        // 1. The signature is checked before the SBOM is parsed.
        SignatureCheck? signature = null;
        if (!File.Exists(signaturePath)) {
            failures.Add("The SBOM is not signed (" + Path.GetFileName(signaturePath) + " was not found).");
        } else {
            signature = trust.Verify(sbomBytes, File.ReadAllBytes(signaturePath), opts.KeyExpiry, opts.Now ?? DateTimeOffset.UtcNow);
            failures.AddRange(signature.Failures);
            notes.AddRange(signature.Notes);
        }
        if (failures.Count > 0 && !opts.ContinueAfterSignatureFailure) {
            return new DirectoryVerification(false, failures, notes, null, signature, sbomSha256, verified, "");
        }

        // 2. Strict parse.
        DirectorySbomDocument sbom;
        try {
            sbom = DirectorySbomDocument.Parse(sbomBytes);
        } catch (SbomFormatException e) {
            failures.Add(e.Message);
            return new DirectoryVerification(false, failures, notes, null, signature, sbomSha256, verified, "");
        }

        if (opts.VerifyFilesOf != null && !opts.VerifyFilesOf(sbom)) {
            return new DirectoryVerification(false, failures, notes, sbom, signature, sbomSha256, verified, "", Skipped: true);
        }
        checkSbom(sbom, failures, notes);

        // 3 and 4. The inventory must equal the SBOM's file list and every digest must match.
        try {
            verified = VerifyEntries(inventory(sbom), sbom, opts, failures, notes);
            CheckLinks(sbom, verified, failures);
        } catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException) {
            failures.Add(e.Message);
            return new DirectoryVerification(false, failures, notes, sbom, signature, sbomSha256, verified, "");
        }

        string digestAlgorithm = opts.AcceptedDigests.FirstOrDefault(a => verified.Count > 0 && verified.Values.All(f => f.Digests.ContainsKey(a))) ?? "";
        return new DirectoryVerification(failures.Count == 0, failures, notes, sbom, signature, sbomSha256, verified, digestAlgorithm);
    }

    /// <summary>
    /// Each link to another SBOM in the inventory must carry that file's verified digest and name its serial number and
    /// version, so the link cannot point at a different SBOM than the one shipped.
    /// </summary>
    private static void CheckLinks(DirectorySbomDocument sbom, IReadOnlyDictionary<string, VerifiedFile> verified, List<string> failures) {
        foreach (SbomLink link in sbom.Links) {
            if (!verified.TryGetValue(link.Path, out VerifiedFile? file)) {
                failures.Add("The linked SBOM " + link.Path + " was not verified.");
                continue;
            }
            List<string> common = [.. link.Hashes.Keys.Where(file.Digests.ContainsKey)];
            if (common.Count == 0 || common.Any(alg => !string.Equals(link.Hashes[alg], file.Digests[alg], StringComparison.OrdinalIgnoreCase))) {
                failures.Add("The link to " + link.Path + " does not carry that file's verified digest.");
                continue;
            }
            if (file.Content.Length == 0) {
                continue;
            }
            try {
                string actual = LinkedBom.Read(link.Path, file.Content).BomLink;
                if (actual != link.BomLink) {
                    failures.Add("The link to " + link.Path + " names " + link.BomLink + ", but that SBOM is " + actual + ".");
                }
            } catch (ArgumentException e) {
                failures.Add(e.Message);
            }
        }
    }

    /// <summary>
    /// The inventory must equal the SBOM's file list, apart from what the signed SBOM excludes (never code), and for
    /// each file every computable digest must match and at least one accepted digest must have been verified.
    /// </summary>
    internal static Dictionary<string, VerifiedFile> VerifyEntries(IReadOnlyList<InventoryEntry> entries, DirectorySbomDocument sbom,
                                                                    DirectoryVerificationOptions opts, List<string> failures, List<string> notes) {
        SbomExclusions exclusions = SbomExclusions.From(sbom);
        Dictionary<string, SbomFile> listed = sbom.Files.ToDictionary(f => f.Path, StringComparer.Ordinal);
        HashSet<string> present = new(entries.Select(entry => entry.Path), StringComparer.Ordinal);
        foreach (InventoryEntry entry in entries.Where(entry => !listed.ContainsKey(entry.Path))) {
            if (!exclusions.Matches(entry.Path)) {
                failures.Add("File is not in the SBOM: " + entry.Path);
            } else if (SbomExclusions.IsCode(entry.Path)) {
                failures.Add("An exclusion pattern matches a file that can run, which must be verified: " + entry.Path);
            } else {
                notes.Add("Excluded by the SBOM, not verified: " + entry.Path);
            }
        }
        failures.AddRange(listed.Keys.Where(path => !present.Contains(path)).Order(StringComparer.Ordinal)
            .Select(path => "File in the SBOM is missing: " + path));

        Dictionary<string, VerifiedFile> verified = new(StringComparer.Ordinal);
        foreach (InventoryEntry entry in entries.Where(entry => listed.ContainsKey(entry.Path))) {
            SbomFile file = listed[entry.Path];
            bool retain = opts.RetainContent == null || opts.RetainContent(entry.Path);
            byte[] content;
            using (Stream stream = entry.Open()) {
                MemoryStream copy = new();
                stream.CopyTo(copy);
                content = copy.ToArray();
            }
            Dictionary<string, string> matched = new(StringComparer.Ordinal);
            IReadOnlyDictionary<string, string> computed = DigestAlgorithms.ComputeAll(
                [.. file.Hashes.Keys.Where(DigestAlgorithms.IsComputable)], new MemoryStream(content, writable: false));
            foreach ((string algorithm, string actual) in computed) {
                if (CryptographicOperations.FixedTimeEquals(Convert.FromHexString(actual), Convert.FromHexString(file.Hashes[algorithm]))) {
                    matched[algorithm] = actual;
                } else {
                    failures.Add(algorithm + " of " + entry.Path + " does not match the SBOM.");
                }
            }
            if (!opts.AcceptedDigests.Any(matched.ContainsKey)) {
                failures.Add("No accepted digest (" + string.Join(", ", opts.AcceptedDigests) + ") of " + entry.Path + " was verified.");
            }
            verified[entry.Path] = new VerifiedFile(entry.Path, entry.Location, matched, retain ? content : []);
        }
        return verified;
    }
}

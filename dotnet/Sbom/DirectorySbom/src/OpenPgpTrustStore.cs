using Org.BouncyCastle.Asn1.Sec;
using Org.BouncyCastle.Asn1.TeleTrust;
using Org.BouncyCastle.Bcpg;
using Org.BouncyCastle.Bcpg.OpenPgp;

namespace DirectorySbom;

/// <summary>
/// Outcome of checking a detached OpenPGP signature.
/// </summary>
/// <param name="Valid">True if a trusted, unrevoked key made a valid signature over the data.</param>
/// <param name="SignerFingerprint">Fingerprint (hex) of the key that made the signature, if one was found.</param>
/// <param name="PrimaryFingerprint">Fingerprint of that key's primary (trust anchor) key.</param>
/// <param name="Failures">Why the signature was not accepted.</param>
/// <param name="Notes">Findings that do not reject under the configured policy, such as an expired key under INFORMATIONAL.</param>
public sealed record SignatureCheck(bool Valid, string? SignerFingerprint, string? PrimaryFingerprint,
    IReadOnlyList<string> Failures, IReadOnlyList<string> Notes);

/// <summary>
/// OpenPGP public keys trusted to sign SBOMs: every armored or binary key file in a directory. A signature is accepted
/// from a primary key, or from a signing subkey bound to it (with a valid binding signature and, for signing
/// subkeys, a valid primary key binding back-signature). Revocation is offline: a key is revoked only if a key file in
/// the trust directory carries a valid revocation signature for it. Copies of one key from several files (for example
/// the original export and a later export that adds a revocation or a new expiry) are joined into one key ring, so the
/// result does not depend on which file is read first.
/// </summary>
public sealed class OpenPgpTrustStore {
    private static readonly HashSet<HashAlgorithmTag> AcceptedSignatureHashes = [
        HashAlgorithmTag.Sha256, HashAlgorithmTag.Sha384, HashAlgorithmTag.Sha512,
        HashAlgorithmTag.Sha3_256, HashAlgorithmTag.Sha3_512
    ];

    /// <summary>ECDSA curves accepted for signing keys: NIST P-256, P-384 and P-521, and Brainpool P256r1, P384r1 and P512r1.</summary>
    private static readonly HashSet<string> AcceptedEcdsaCurves = [
        SecObjectIdentifiers.SecP256r1.Id, SecObjectIdentifiers.SecP384r1.Id, SecObjectIdentifiers.SecP521r1.Id,
        TeleTrusTObjectIdentifiers.BrainpoolP256R1.Id, TeleTrusTObjectIdentifiers.BrainpoolP384R1.Id, TeleTrusTObjectIdentifiers.BrainpoolP512R1.Id
    ];

    private const int MinimumRsaBits = 2048;

    private readonly List<PgpPublicKeyRing> rings;

    /// <summary>Notes about key files that could not be read.</summary>
    public IReadOnlyList<string> LoadNotes {
        get;
    }

    /// <summary>Number of trusted primary keys.</summary>
    public int Count => rings.Count;

    private OpenPgpTrustStore(List<PgpPublicKeyRing> rings, List<string> notes) {
        this.rings = rings;
        LoadNotes = notes;
    }

    /// <param name="trustDirectory">Directory of key files. Files that are not OpenPGP public keys are skipped with a note.</param>
    public static OpenPgpTrustStore Load(string trustDirectory) {
        List<PgpPublicKeyRing> rings = [];
        List<string> notes = [];
        if (!Directory.Exists(trustDirectory)) {
            return new OpenPgpTrustStore(rings, ["Trust directory not found: " + trustDirectory]);
        }
        foreach (string file in Directory.EnumerateFiles(trustDirectory).Order(StringComparer.Ordinal)) {
            try {
                using Stream input = PgpUtilities.GetDecoderStream(File.OpenRead(file));
                rings.AddRange(new PgpPublicKeyRingBundle(input).GetKeyRings());
            } catch (Exception e) when (e is PgpException or IOException or ArgumentException) {
                notes.Add("Skipped " + Path.GetFileName(file) + ": not an OpenPGP public key file (" + e.Message + ").");
            }
        }
        return new OpenPgpTrustStore(Join(rings, notes), notes);
    }

    /// <summary>
    /// Load from key material already in memory, for example in tests. Copies of one key are joined.
    /// </summary>
    public static OpenPgpTrustStore FromKeyRings(IEnumerable<PgpPublicKeyRing> keyRings) {
        List<string> notes = [];
        return new OpenPgpTrustStore(Join(keyRings, notes), notes);
    }

    /// <summary>One ring per primary key, holding every signature and subkey from every copy.</summary>
    private static List<PgpPublicKeyRing> Join(IEnumerable<PgpPublicKeyRing> rings, List<string> notes) {
        List<PgpPublicKeyRing> joined = [];
        foreach (PgpPublicKeyRing ring in rings) {
            int index = joined.FindIndex(existing => existing.GetPublicKey().GetFingerprint().AsSpan()
                .SequenceEqual(ring.GetPublicKey().GetFingerprint()));
            if (index < 0) {
                joined.Add(ring);
                continue;
            }
            try {
                joined[index] = PgpPublicKeyRing.Join(joined[index], ring, false, false);
            } catch (PgpException e) {
                notes.Add("Could not join copies of key " + Fingerprint(ring.GetPublicKey()) + ": " + e.Message);
            }
        }
        return joined;
    }

    /// <summary>
    /// Check a detached signature (armored or binary) over <paramref name="data"/>.
    /// </summary>
    /// <param name="data">The exact signed bytes.</param>
    /// <param name="detachedSignature">The signature file's bytes.</param>
    /// <param name="keyExpiry">How an expired signing key or primary key is treated.</param>
    /// <param name="now">The time expiry is evaluated at.</param>
    public SignatureCheck Verify(byte[] data, byte[] detachedSignature, SbomPolicy keyExpiry, DateTimeOffset now) {
        List<string> failures = [];
        List<string> notes = [];
        List<PgpSignature> signatures;
        try {
            signatures = ReadSignatures(detachedSignature);
        } catch (Exception e) when (e is PgpException or IOException) {
            return new SignatureCheck(false, null, null, ["The signature file could not be read: " + e.Message], notes);
        }
        if (signatures.Count == 0) {
            return new SignatureCheck(false, null, null, ["The signature file contains no signature."], notes);
        }
        if (rings.Count == 0) {
            failures.Add("No trusted OpenPGP keys were found.");
        }

        foreach (PgpSignature signature in signatures) {
            List<string> attempt = [];
            List<string> attemptNotes = [];
            (PgpPublicKeyRing ring, PgpPublicKey key)? found = FindKey(signature.KeyId);
            if (found == null) {
                failures.Add($"Signature by key {signature.KeyId:X16} is not from a trusted key.");
                continue;
            }
            (PgpPublicKeyRing ringFound, PgpPublicKey signer) = found.Value;
            PgpPublicKey primary = ringFound.GetPublicKey();
            string signerFingerprint = Fingerprint(signer);
            string primaryFingerprint = Fingerprint(primary);

            if (signature.SignatureType != PgpSignature.BinaryDocument) {
                attempt.Add("Signature type " + signature.SignatureType + " is not a binary document signature.");
            }
            if (!AcceptedSignatureHashes.Contains(signature.HashAlgorithm)) {
                attempt.Add("Signature hash algorithm " + signature.HashAlgorithm + " is not accepted.");
            }
            if (SigningKeyProblem(signer) is string keyProblem) {
                attempt.Add(keyProblem);
            }
            if (!signer.IsMasterKey && !SubkeyIsBoundForSigning(primary, signer)) {
                attempt.Add("Signing subkey " + signerFingerprint + " is not validly bound to " + primaryFingerprint + " for signing.");
            }
            if (IsRevoked(primary, primary) || (!signer.IsMasterKey && IsRevoked(primary, signer))) {
                attempt.Add("Key " + signerFingerprint + " is revoked.");
            }
            if (signature.CreationTime < signer.CreationTime) {
                attempt.Add("The signature predates the key that made it.");
            }
            foreach (PgpPublicKey key in signer.IsMasterKey ? [signer] : new[] { primary, signer }) {
                long validSeconds = key.GetValidSeconds();
                if (validSeconds > 0 && key.CreationTime.AddSeconds(validSeconds) < now.UtcDateTime) {
                    string message = "Key " + Fingerprint(key) + " expired on " + key.CreationTime.AddSeconds(validSeconds).ToString("u") + ".";
                    if (keyExpiry == SbomPolicy.ENFORCED) {
                        attempt.Add(message);
                    } else if (keyExpiry == SbomPolicy.INFORMATIONAL) {
                        attemptNotes.Add(message);
                    }
                }
            }
            bool cryptographicallyValid;
            try {
                signature.InitVerify(signer);
                signature.Update(data);
                cryptographicallyValid = signature.Verify();
            } catch (PgpException e) {
                attempt.Add("The signature could not be verified: " + e.Message);
                cryptographicallyValid = false;
            }
            if (!cryptographicallyValid && attempt.Count == 0) {
                attempt.Add("The signature by " + signerFingerprint + " does not match the data.");
            } else if (!cryptographicallyValid) {
                attempt.Add("The signature does not match the data.");
            }
            if (attempt.Count == 0) {
                return new SignatureCheck(true, signerFingerprint, primaryFingerprint, [], attemptNotes);
            }
            failures.AddRange(attempt);
            notes.AddRange(attemptNotes);
        }
        return new SignatureCheck(false, null, null, failures, notes);
    }

    /// <summary>
    /// Signatures must come from a key of an algorithm approved for signing (NIST FIPS 186-5 and the European and German
    /// recommendations): RSA of at least 2048 bits, ECDSA on an accepted curve, or EdDSA. DSA and others are refused.
    /// </summary>
    /// <returns>Why the key is refused, or null.</returns>
    private static string? SigningKeyProblem(PgpPublicKey key) {
        return key.Algorithm switch {
            PublicKeyAlgorithmTag.RsaGeneral or PublicKeyAlgorithmTag.RsaSign => key.BitStrength >= MinimumRsaBits ? null
                : $"Key {Fingerprint(key)} is RSA with {key.BitStrength} bits; at least {MinimumRsaBits} are required.",
            PublicKeyAlgorithmTag.ECDsa => key.PublicKeyPacket.Key is ECPublicBcpgKey ec && AcceptedEcdsaCurves.Contains(ec.CurveOid.Id) ? null
                : $"Key {Fingerprint(key)} is ECDSA on a curve that is not accepted.",
            PublicKeyAlgorithmTag.EdDsa_Legacy or PublicKeyAlgorithmTag.Ed25519 or PublicKeyAlgorithmTag.Ed448 => null,
            _ => $"Key {Fingerprint(key)} uses {key.Algorithm}, which is not accepted for signatures."
        };
    }

    private (PgpPublicKeyRing, PgpPublicKey)? FindKey(long keyId) {
        foreach (PgpPublicKeyRing ring in rings) {
            PgpPublicKey? key = ring.GetPublicKey(keyId);
            if (key != null) {
                return (ring, key);
            }
        }
        return null;
    }

    /// <summary>The most signatures a signature file may hold; a detached signature holds one per signing key.</summary>
    private const int MaxSignatures = 16;

    /// <summary>The largest signature file read, far above any detached signature.</summary>
    private const int MaxSignatureFileBytes = 64 * 1024;

    /// <summary>
    /// Reads the signatures of a detached signature file before any of them is checked, so the file's size and
    /// signature count are bounded, and compressed data (which a detached signature never holds) is refused.
    /// </summary>
    private static List<PgpSignature> ReadSignatures(byte[] detachedSignature) {
        if (detachedSignature.Length > MaxSignatureFileBytes) {
            throw new PgpException($"The signature file is larger than {MaxSignatureFileBytes} bytes.");
        }
        using Stream input = PgpUtilities.GetDecoderStream(new MemoryStream(detachedSignature));
        PgpObjectFactory factory = new(input);
        List<PgpSignature> signatures = [];
        object? next;
        while ((next = factory.NextPgpObject()) != null) {
            if (next is PgpCompressedData) {
                throw new PgpException("It holds compressed data, which a detached signature does not.");
            }
            if (next is PgpSignatureList list) {
                for (int i = 0; i < list.Count; i++) {
                    if (signatures.Count == MaxSignatures) {
                        throw new PgpException($"It holds more than {MaxSignatures} signatures.");
                    }
                    signatures.Add(list[i]);
                }
            }
        }
        return signatures;
    }

    /// <summary>
    /// A subkey signs on the primary's behalf only with a valid subkey binding signature from the primary that allows
    /// signing (or sets no key flags), and an embedded primary key binding signature made by the subkey.
    /// </summary>
    private static bool SubkeyIsBoundForSigning(PgpPublicKey primary, PgpPublicKey subkey) {
        foreach (PgpSignature binding in subkey.GetSignaturesOfType(PgpSignature.SubkeyBinding)) {
            try {
                binding.InitVerify(primary);
                if (!binding.VerifyCertification(primary, subkey)) {
                    continue;
                }
                PgpSignatureSubpacketVector? hashed = binding.GetHashedSubPackets();
                int flags = hashed?.GetKeyFlags() ?? 0;
                if (flags != 0 && (flags & PgpKeyFlags.CanSign) == 0) {
                    continue;
                }
                // The back-signature is self-authenticating (made by the subkey over both keys), so it is accepted from
                // the unhashed area too, where GnuPG puts it, as well as the hashed area.
                IEnumerable<PgpSignature> embedded = new[] { hashed, binding.GetUnhashedSubPackets() }
                    .SelectMany(EmbeddedSignatures);
                foreach (PgpSignature back in embedded.Where(sig => sig.SignatureType == PgpSignature.PrimaryKeyBinding)) {
                    back.InitVerify(subkey);
                    if (back.VerifyCertification(primary, subkey)) {
                        return true;
                    }
                }
            } catch (PgpException) {
                // An unverifiable binding does not bind.
            }
        }
        return false;
    }

    private static IEnumerable<PgpSignature> EmbeddedSignatures(PgpSignatureSubpacketVector? packets) {
        PgpSignatureList? list = packets?.GetEmbeddedSignatures();
        for (int i = 0; list != null && i < list.Count; i++) {
            yield return list[i];
        }
    }

    private static bool IsRevoked(PgpPublicKey primary, PgpPublicKey key) {
        int type = key.IsMasterKey ? PgpSignature.KeyRevocation : PgpSignature.SubkeyRevocation;
        foreach (PgpSignature revocation in key.GetSignaturesOfType(type)) {
            try {
                revocation.InitVerify(primary);
                bool valid = key.IsMasterKey ? revocation.VerifyCertification(key) : revocation.VerifyCertification(primary, key);
                if (valid) {
                    return true;
                }
            } catch (PgpException) {
                // An invalid revocation signature revokes nothing.
            }
        }
        return false;
    }

    /// <returns>The key's fingerprint as uppercase hex.</returns>
    public static string Fingerprint(PgpPublicKey key) => Convert.ToHexString(key.GetFingerprint());
}

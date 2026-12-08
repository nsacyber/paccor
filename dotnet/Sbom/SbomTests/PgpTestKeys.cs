using Org.BouncyCastle.Bcpg;
using Org.BouncyCastle.Bcpg.OpenPgp;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Security;

namespace SbomTestSupport {
    /// <summary>
    /// Throwaway OpenPGP keys generated in-process, for signing fixture bundles.
    /// </summary>
    internal sealed class PgpTestKeys {
        private static readonly SecureRandom Random = new();

        public PgpPublicKeyRing PublicRing { get; private set; }
        public PgpPrivateKey SigningKey { get; }
        public PgpPublicKey SigningPublicKey { get; }
        private readonly PgpKeyPair primary;

        private PgpTestKeys(PgpPublicKeyRing ring, PgpKeyPair primary, PgpPrivateKey signingKey, PgpPublicKey signingPublicKey) {
            PublicRing = ring;
            this.primary = primary;
            SigningKey = signingKey;
            SigningPublicKey = signingPublicKey;
        }

        private static AsymmetricCipherKeyPair RsaKeyPair(int bits = 2048) {
            IAsymmetricCipherKeyPairGenerator generator = GeneratorUtilities.GetKeyPairGenerator("RSA");
            generator.Init(new RsaKeyGenerationParameters(BigInteger.ValueOf(0x10001), Random, bits, 25));
            return generator.GenerateKeyPair();
        }

        /// <param name="validSeconds">Key lifetime from its creation; 0 for no expiry.</param>
        /// <param name="createdAgo">How long ago the key was created.</param>
        /// <param name="signingSubkey">Sign with a subkey bound to the primary instead of the primary itself.</param>
        /// <param name="hashedBackSignature">Put the subkey's back-signature in the binding's hashed area instead of the
        /// unhashed area, where GnuPG puts it.</param>
        /// <param name="rsaBits">Size of the primary key.</param>
        public static PgpTestKeys Create(long validSeconds = 0, TimeSpan? createdAgo = null, bool signingSubkey = false,
                                         bool hashedBackSignature = false, int rsaBits = 2048) {
            DateTime created = DateTime.UtcNow - (createdAgo ?? TimeSpan.FromMinutes(5));
            PgpKeyPair primary = new(PublicKeyAlgorithmTag.RsaGeneral, RsaKeyPair(rsaBits), created);
            PgpSignatureSubpacketGenerator hashed = new();
            hashed.SetKeyFlags(false, signingSubkey ? PgpKeyFlags.CanCertify : PgpKeyFlags.CanSign | PgpKeyFlags.CanCertify);
            if (validSeconds > 0) {
                hashed.SetKeyExpirationTime(false, validSeconds);
            }
            PgpKeyRingGenerator generator = new(PgpSignature.PositiveCertification, primary, "paccor test <test@example.invalid>",
                SymmetricKeyAlgorithmTag.Aes256, "unused".ToCharArray(), true, hashed.Generate(), null, Random);
            if (!signingSubkey) {
                return new PgpTestKeys(generator.GeneratePublicKeyRing(), primary, primary.PrivateKey, primary.PublicKey);
            }

            PgpKeyPair subkey = new(PublicKeyAlgorithmTag.RsaGeneral, RsaKeyPair(), created);
            // The primary key binding (back-)signature, made by the subkey, that a signing subkey must carry.
            PgpSignatureGenerator back = new(PublicKeyAlgorithmTag.RsaGeneral, HashAlgorithmTag.Sha256);
            back.InitSign(PgpSignature.PrimaryKeyBinding, subkey.PrivateKey);
            PgpSignature backSignature = back.GenerateCertification(primary.PublicKey, subkey.PublicKey);
            PgpSignatureSubpacketGenerator subkeyPackets = new();
            subkeyPackets.SetKeyFlags(false, PgpKeyFlags.CanSign);
            PgpSignatureSubpacketGenerator unhashedPackets = new();
            (hashedBackSignature ? subkeyPackets : unhashedPackets).SetEmbeddedSignature(false, backSignature);
            generator.AddSubKey(subkey, subkeyPackets.Generate(), unhashedPackets.Generate());
            PgpPublicKeyRing ring = generator.GeneratePublicKeyRing();
            return new PgpTestKeys(ring, primary, subkey.PrivateKey, ring.GetPublicKey(subkey.KeyId));
        }

        /// <summary>Add a valid revocation of the primary key to the public ring (the ring before is unchanged).</summary>
        public void Revoke() {
            PgpSignatureGenerator generator = new(PublicKeyAlgorithmTag.RsaGeneral, HashAlgorithmTag.Sha256);
            generator.InitSign(PgpSignature.KeyRevocation, primary.PrivateKey);
            PgpSignature revocation = generator.GenerateCertification(PublicRing.GetPublicKey());
            PublicRing = PgpPublicKeyRing.InsertPublicKey(PublicRing, PgpPublicKey.AddCertification(PublicRing.GetPublicKey(), revocation));
        }

        /// <returns>An armored detached signature over <paramref name="data"/>.</returns>
        public byte[] SignDetached(byte[] data, HashAlgorithmTag hash = HashAlgorithmTag.Sha512) {
            PgpSignatureGenerator generator = new(SigningPublicKey.Algorithm, hash);
            generator.InitSign(PgpSignature.BinaryDocument, SigningKey);
            generator.Update(data);
            PgpSignature signature = generator.Generate();
            using MemoryStream output = new();
            using (ArmoredOutputStream armor = new(output)) {
                signature.Encode(armor);
            }
            return output.ToArray();
        }

        /// <summary>Write the armored public ring to <paramref name="path"/>.</summary>
        public void WritePublicKey(string path) {
            using FileStream file = File.Create(path);
            using ArmoredOutputStream armor = new(file);
            PublicRing.Encode(armor);
        }

        public string Fingerprint => Convert.ToHexString(SigningPublicKey.GetFingerprint());
    }
}

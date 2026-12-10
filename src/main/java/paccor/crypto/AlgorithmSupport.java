package paccor.crypto;

import java.io.IOException;
import java.io.OutputStream;
import java.math.BigInteger;
import java.security.GeneralSecurityException;
import java.security.InvalidAlgorithmParameterException;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.util.Arrays;
import java.util.Objects;
import java.util.Optional;
import java.util.logging.Level;
import lombok.extern.java.Log;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.pkcs.RSASSAPSSparams;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.Signer;
import org.bouncycastle.crypto.engines.RSABlindedEngine;
import org.bouncycastle.crypto.signers.DSADigestSigner;
import org.bouncycastle.crypto.signers.ECDSASigner;
import org.bouncycastle.crypto.signers.Ed25519Signer;
import org.bouncycastle.crypto.signers.HashMLDSASigner;
import org.bouncycastle.crypto.signers.MLDSASigner;
import org.bouncycastle.crypto.signers.PSSSigner;
import org.bouncycastle.crypto.signers.RSADigestSigner;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.DefaultDigestAlgorithmIdentifierFinder;
import org.bouncycastle.operator.DigestAlgorithmIdentifierFinder;
import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.operator.bc.BcDigestProvider;
import paccor.cert.CertSigEncoding;
import paccor.exception.PaccorException;
import paccor.exception.SignatureFailedException;
import paccor.exception.UnsupportedAlgorithmException;

/**
 * Signing, verification and digest operations for the algorithms in {@link SignatureAlgorithm} and
 * {@link HashAlgorithm}. Algorithm facts (OIDs, names, hashes) live in those catalogs, not here.
 */
@Log
public final class AlgorithmSupport {
    private AlgorithmSupport() {}

    private static boolean inFamily(ASN1ObjectIdentifier oid, SignatureFamily family) {
        return SignatureFamily.of(oid).filter(family::equals).isPresent();
    }

    /**
     * Whether an OID is an ECDSA signature algorithm.
     * @param oid a signature algorithm OID
     * @return true for ECDSA
     */
    public static boolean isEcdsa(ASN1ObjectIdentifier oid) {
        return inFamily(oid, SignatureFamily.ECDSA);
    }

    /**
     * Whether an OID is an ML-DSA signature algorithm (FIPS 204).
     * @param oid a signature algorithm OID
     * @return true for ML-DSA-44, ML-DSA-65 and ML-DSA-87
     */
    public static boolean isMlDsa(ASN1ObjectIdentifier oid) {
        return inFamily(oid, SignatureFamily.ML_DSA);
    }

    /**
     * Whether an OID is a HashML-DSA signature algorithm (FIPS 204).
     * @param oid a signature algorithm OID
     * @return true for HashML-DSA
     */
    public static boolean isHashMlDsa(ASN1ObjectIdentifier oid) {
        return inFamily(oid, SignatureFamily.HASH_ML_DSA);
    }

    /**
     * Whether an OID is an RSASSA-PKCS1-v1_5 signature algorithm.
     * @param oid a signature algorithm OID
     * @return true for RSASSA-PKCS1-v1_5
     */
    public static boolean isRsaPkcs1(ASN1ObjectIdentifier oid) {
        return inFamily(oid, SignatureFamily.RSA_PKCS1);
    }

    /**
     * Whether an OID is RSASSA-PSS (id-RSASSA-PSS, RFC 4055).
     * @param oid a signature algorithm OID
     * @return true for RSASSA-PSS
     */
    public static boolean isRsaPss(ASN1ObjectIdentifier oid) {
        return inFamily(oid, SignatureFamily.RSA_PSS);
    }

    /**
     * Whether an OID is Ed25519 (id-Ed25519, RFC 8410).
     * @param oid a signature algorithm OID
     * @return true for Ed25519
     */
    public static boolean isEd25519(ASN1ObjectIdentifier oid) {
        return inFamily(oid, SignatureFamily.ED25519);
    }

    /**
     * Whether an OID is a hash algorithm paccor knows.
     * @param oid an algorithm OID
     * @return true if paccor knows it as a hash algorithm
     */
    public static boolean isDigest(ASN1ObjectIdentifier oid) {
        return HashAlgorithm.fromOid(oid).isPresent();
    }

    /**
     * Whether two algorithm identifiers are the same algorithm.
     * @param a an algorithm
     * @param b another algorithm
     * @return true if both have the same OID and the same parameters, treating absent and NULL parameters alike
     */
    public static boolean sameAlgorithm(AlgorithmIdentifier a, AlgorithmIdentifier b) {
        return a.getAlgorithm().equals(b.getAlgorithm())
                && Objects.equals(normalizedParameters(a.getParameters()), normalizedParameters(b.getParameters()));
    }

    private static ASN1Primitive normalizedParameters(ASN1Encodable parameters) {
        return Optional.ofNullable(parameters)
                .map(ASN1Encodable::toASN1Primitive)
                .filter(primitive -> !DERNull.INSTANCE.equals(primitive))
                .orElse(null);
    }

    /**
     * The hash algorithm a signature algorithm uses: from the catalog for ECDSA, RSA PKCS#1 v1.5 and HashML-DSA, from
     * the parameters for RSASSA-PSS. Ed25519 and ML-DSA sign the message itself and have none.
     * @param algId the signature algorithm
     * @return the hash algorithm OID, if the signature algorithm has one
     */
    public static Optional<ASN1ObjectIdentifier> signatureHashOid(AlgorithmIdentifier algId) {
        return Optional.ofNullable(algId).flatMap(id -> {
            if (isRsaPss(id.getAlgorithm())) {
                try {
                    return Optional.of(RSASSAPSSparams.getInstance(id.getParameters()).getHashAlgorithm().getAlgorithm());
                } catch (RuntimeException e) {
                    return Optional.empty();
                }
            }
            return SignatureAlgorithm.firstWithOid(id.getAlgorithm())
                    .flatMap(SignatureAlgorithm::getHash)
                    .map(HashAlgorithm::getOid);
        });
    }

    /**
     * Unified Signer construction used by both signer and verifier builders.
     * For signing, pass digAlg directly (already chosen). For verification, pass a finder to derive digAlg.
     * @param sigAlgId The signature algorithm identifier
     * @param digestProvider The digest provider
     * @param digAlgOrNull The digest algorithm identifier, or null to derive from the signature algorithm
     * @param finderOrNull The digest algorithm finder, or null to derive from the signature algorithm
     * @return The signer
     * @throws OperatorCreationException To meet BouncyCastle library. If the signer cannot be created
     */
    public static Signer buildSigner(AlgorithmIdentifier sigAlgId,
                                     BcDigestProvider digestProvider,
                                     AlgorithmIdentifier digAlgOrNull,
                                     DigestAlgorithmIdentifierFinder finderOrNull) throws OperatorCreationException {
        ASN1ObjectIdentifier oid = sigAlgId.getAlgorithm();
        SignatureFamily family = SignatureFamily.of(oid)
                .orElseThrow(() -> new OperatorCreationException("Could not build signer", new UnsupportedAlgorithmException(oid)));
        return switch (family) {
            case ML_DSA -> new MLDSASigner();
            case HASH_ML_DSA -> new HashMLDSASigner();
            case RSA_PSS -> buildPssSigner(sigAlgId, digestProvider);
            case ED25519 -> new Ed25519Signer();
            case ECDSA -> new DSADigestSigner(new ECDSASigner(), digest(sigAlgId, digestProvider, digAlgOrNull, finderOrNull));
            case RSA_PKCS1 -> new RSADigestSigner(digest(sigAlgId, digestProvider, digAlgOrNull, finderOrNull));
        };
    }

    private static Digest digest(AlgorithmIdentifier sigAlgId, BcDigestProvider digestProvider,
                                 AlgorithmIdentifier digAlgOrNull, DigestAlgorithmIdentifierFinder finderOrNull)
            throws OperatorCreationException {
        AlgorithmIdentifier digAlg = Optional.ofNullable(digAlgOrNull)
                .or(() -> Optional.ofNullable(finderOrNull).map(finder -> finder.find(sigAlgId)))
                .or(() -> signatureHashOid(sigAlgId).map(AlgorithmIdentifier::new))
                .orElseThrow(() -> new OperatorCreationException("No digest for " + sigAlgId.getAlgorithm()));
        return digestProvider.get(digAlg);
    }

    /**
     * Builds a PSS signer from the given parameters.
     * @param sigAlgId The signature algorithm identifier
     * @param digestProvider The digest provider
     * @return The PSS signer
     * @throws OperatorCreationException If the signer cannot be created
     */
    public static PSSSigner buildPssSigner(AlgorithmIdentifier sigAlgId,
                                           BcDigestProvider digestProvider) throws OperatorCreationException {
        RSASSAPSSparams p = RSASSAPSSparams.getInstance(sigAlgId.getParameters());
        if (!PKCSObjectIdentifiers.id_mgf1.equals(p.getMaskGenAlgorithm().getAlgorithm())) {
            throw new OperatorCreationException("Unsupported RSASSA-PSS mask generation function: "
                    + p.getMaskGenAlgorithm().getAlgorithm());
        }
        if (!BigInteger.ONE.equals(p.getTrailerField())) {
            throw new OperatorCreationException("Unsupported RSASSA-PSS trailer field: " + p.getTrailerField());
        }
        Digest hash = digestProvider.get(p.getHashAlgorithm());
        AlgorithmIdentifier mgf = AlgorithmIdentifier.getInstance(p.getMaskGenAlgorithm().getParameters());
        Digest mgfHash = digestProvider.get(mgf);
        int saltLen = p.getSaltLength().intValueExact();
        return new PSSSigner(new RSABlindedEngine(), hash, mgfHash, saltLen, PSSSigner.TRAILER_IMPLICIT);
    }

    /**
     * The JCA name of a signature algorithm.
     * @param algId The algorithm identifier
     * @return The JCA signature algorithm name
     * @throws UnsupportedAlgorithmException If the algorithm is not supported
     */
    public static String jcaSignatureName(AlgorithmIdentifier algId) throws UnsupportedAlgorithmException {
        return SignatureAlgorithm.firstWithOid(algId.getAlgorithm())
                .map(SignatureAlgorithm::getJcaName)
                .orElseThrow(() -> new UnsupportedAlgorithmException(algId.getAlgorithm()));
    }

    /**
     * A signature algorithm's name for messages.
     * @param algId a signature algorithm, or null
     * @return its JCA name, its OID when paccor does not know it, or null
     */
    public static String printSignatureNameOrOid(AlgorithmIdentifier algId) {
        return Optional.ofNullable(algId)
                .map(id -> SignatureAlgorithm.firstWithOid(id.getAlgorithm())
                        .map(SignatureAlgorithm::getJcaName)
                        .orElse(id.getAlgorithm().getId()))
                .orElse(null);
    }

    /**
     * The JCA name of a hash algorithm.
     * @param oid The hash algorithm OID
     * @return The JCA hash algorithm name
     * @throws InvalidAlgorithmParameterException if paccor does not support the hash
     */
    public static String jcaHashName(ASN1ObjectIdentifier oid) throws InvalidAlgorithmParameterException {
        return HashAlgorithm.fromOid(oid)
                .map(HashAlgorithm::getJcaName)
                .orElseThrow(() -> unsupportedHash(oid));
    }

    /**
     * Hashes bytes with the given algorithm.
     * @param bytes The bytes to hash
     * @param oid The hash algorithm OID
     * @return The digest
     * @throws GeneralSecurityException If the algorithm is unsupported or unavailable
     */
    public static byte[] digest(byte[] bytes, ASN1ObjectIdentifier oid) throws GeneralSecurityException {
        return HashAlgorithm.fromOid(oid).orElseThrow(() -> unsupportedHash(oid)).digest(bytes);
    }

    private static InvalidAlgorithmParameterException unsupportedHash(ASN1ObjectIdentifier oid) {
        return new InvalidAlgorithmParameterException("Unsupported hash algorithm OID: " + (oid == null ? "null" : oid.getId()));
    }

    /**
     * The MGF1 parameters that use a hash, for RSASSA-PSS.
     * @param jcaHashName The JCA hash name
     * @return The MGF1ParameterSpec for the given hash name
     * @throws InvalidAlgorithmParameterException if paccor does not support the hash
     */
    public static MGF1ParameterSpec mgf1ParameterSpec(String jcaHashName) throws InvalidAlgorithmParameterException {
        return HashAlgorithm.fromJcaName(jcaHashName)
                .map(HashAlgorithm::getMgf1)
                .orElseThrow(() -> new InvalidAlgorithmParameterException("Unsupported JCA hash name: " + jcaHashName));
    }

    /**
     * Converts a P1363 signature to DER format when the encoding says P1363 and the algorithm is ECDSA.
     * @param sig The signature
     * @param enc The signature encoding
     * @param algId The algorithm identifier
     * @return The DER-encoded signature
     */
    public static byte[] maybeConvertToDer(byte[] sig, CertSigEncoding enc, AlgorithmIdentifier algId) {
        if (enc == CertSigEncoding.P1363 && isEcdsa(algId.getAlgorithm())) {
            return ecdsaP1363ToDer(sig);
        }
        return sig;
    }

    /**
     * Converts a P1363 signature to DER format.
     * @param sig The P1363 signature
     * @return The DER-encoded signature
     */
    public static byte[] ecdsaP1363ToDer(byte[] sig) {
        if (sig == null || sig.length == 0 || sig.length % 2 != 0) {
            String msg = "P1363 signature size is invalid.";
            log.log(Level.FINE, msg);
            throw new RuntimeException(msg);
        }

        int len = sig.length / 2;
        BigInteger r = new BigInteger(1, Arrays.copyOfRange(sig, 0, len));
        BigInteger s = new BigInteger(1, Arrays.copyOfRange(sig, len, sig.length));
        try {
            return new DERSequence(new ASN1Encodable[] {new ASN1Integer(r), new ASN1Integer(s)}).getEncoded("DER");
        } catch (Exception e) {
            log.log(Level.FINE, "P1363 signature conversion failed", e);
            throw new RuntimeException(e);
        }
    }

    /**
     * Signs with a JCA private key, such as one from a PKCS #12 file or a PKCS #11 token.
     * @param tbs the bytes to sign
     * @param algId the signature algorithm, with its parameters
     * @param key the private key
     * @return the signature, DER-encoded for ECDSA
     * @throws GeneralSecurityException if the provider cannot sign
     * @throws PaccorException if paccor does not support the algorithm
     */
    public static byte[] signWithJca(byte[] tbs, AlgorithmIdentifier algId, PrivateKey key)
            throws GeneralSecurityException, PaccorException {
        Signature signature = Signature.getInstance(jcaSignatureName(algId));
        maybeInitPss(signature, algId);
        signature.initSign(key);
        signature.update(tbs);
        return signature.sign();
    }

    /**
     * Signs with BouncyCastle's lightweight API, which also covers ML-DSA.
     * @param tbs the bytes to sign
     * @param algId the signature algorithm, with its parameters
     * @param pki the private key
     * @return the signature
     * @throws PaccorException if the key or algorithm cannot be used, or signing fails
     */
    public static byte[] signWithBc(byte[] tbs, AlgorithmIdentifier algId, PrivateKeyInfo pki) throws PaccorException {
        AlgorithmIdentifier digAlg = new DefaultDigestAlgorithmIdentifierFinder().find(algId);
        try {
            ContentSigner signer = new PcBcContentSignerBuilder(algId, digAlg).build(PqcHelper.createKeyFromInfo(pki));
            try (OutputStream os = signer.getOutputStream()) {
                os.write(tbs);
            }
            return signer.getSignature();
        } catch (IOException | OperatorCreationException e) {
            log.log(Level.FINE, "Signature failed", e);
            throw new SignatureFailedException(e.getMessage(), e);
        }
    }

    /**
     * Sets the RSASSA-PSS parameters of a JCA signature from the algorithm identifier; other algorithms are left alone.
     * @param s the signature, before it is initialized for signing or verification
     * @param algId the signature algorithm
     * @throws InvalidAlgorithmParameterException if the PSS parameters use a hash paccor does not support
     */
    public static void maybeInitPss(Signature s, AlgorithmIdentifier algId) throws InvalidAlgorithmParameterException {
        if (isRsaPss(algId.getAlgorithm())) {
            RSASSAPSSparams p = RSASSAPSSparams.getInstance(algId.getParameters());
            String hashName = jcaHashName(p.getHashAlgorithm().getAlgorithm());
            String mgfHashName = jcaHashName(AlgorithmIdentifier.getInstance(p.getMaskGenAlgorithm().getParameters()).getAlgorithm());
            PSSParameterSpec spec = new PSSParameterSpec(hashName, "MGF1", mgf1ParameterSpec(mgfHashName),
                    p.getSaltLength().intValueExact(), p.getTrailerField().intValueExact());
            s.setParameter(spec);
        }
    }
}

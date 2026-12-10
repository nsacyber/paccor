package paccor.tcg.credential;

import com.fasterxml.jackson.annotation.JsonAlias;
import com.fasterxml.jackson.annotation.JsonFormat;
import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;
import jakarta.validation.constraints.NotNull;
import java.util.List;
import paccor.crypto.HashAlgorithm;
import paccor.json.AlgorithmIdentifierDeserializer;
import paccor.json.schema.ComponentSchema;
import lombok.Builder;
import lombok.EqualsAndHashCode;
import lombok.Getter;
import lombok.NonNull;
import lombok.extern.jackson.Jacksonized;
import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1Object;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.ASN1TaggedObject;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.cert.X509AttributeCertificateHolder;
import org.bouncycastle.cert.X509CertificateHolder;
import tools.jackson.databind.annotation.JsonDeserialize;

/**
 * <pre>{@code
 * HashedCertificateIdentifier ::= SEQUENCE {
 *      hashAlgorithm AlgorithmIdentifier,
 *      hashOverSignatureValue OCTET STRING }
 * }</pre>
 */
@Builder(toBuilder = true)
@EqualsAndHashCode(callSuper = false)
@Getter
@Jacksonized
@JsonFormat(with = JsonFormat.Feature.ACCEPT_CASE_INSENSITIVE_PROPERTIES)
@JsonIgnoreProperties(ignoreUnknown = true)
public class HashedCertificateIdentifier extends ASN1Object {
    private static final int SEQUENCE_SIZE = 2;

    @JsonDeserialize(using = AlgorithmIdentifierDeserializer.class)
    @JsonProperty(ComponentSchema.HASH_ALGORITHM)
    @JsonAlias(ComponentSchema.HASH_ALG)
    @NonNull
    @NotNull
    private final AlgorithmIdentifier hashAlgorithm;
    @JsonProperty(ComponentSchema.HASH)
    @JsonAlias({ComponentSchema.HASH_OVER_SIGNATURE_VALUE, ComponentSchema.HASH_VALUE})
    @NonNull
    @NotNull
    private final ASN1OctetString hashOverSignatureValue;

    /**
     * Creates a new HashedCertificateIdentifier.
     * @param hashAlgorithm the hash algorithm
     * @param hashOverSignatureValue the hash over signature value
     */
    public HashedCertificateIdentifier(
            @NonNull AlgorithmIdentifier hashAlgorithm,
            @NonNull ASN1OctetString hashOverSignatureValue) {
        this.hashAlgorithm = hashAlgorithm;
        this.hashOverSignatureValue = hashOverSignatureValue;
    }

    /**
     * Creates a new HashedCertificateIdentifier with no fields set. Use {@code builder()} to make one with values.
     */
    public HashedCertificateIdentifier() {
        this.hashAlgorithm = null;
        this.hashOverSignatureValue = null;
    }

    /**
     * Attempts to cast the provided object.
     * If the object is an ASN1Sequence, the object is parsed by fromASN1Sequence.
     * @param obj the object to parse
     * @return HashedCertificateIdentifier
     */
    public static HashedCertificateIdentifier getInstance(Object obj) {
        if (obj == null || obj instanceof HashedCertificateIdentifier) {
            return (HashedCertificateIdentifier) obj;
        }
        if (obj instanceof ASN1Sequence || obj instanceof ASN1TaggedObject) {
            return HashedCertificateIdentifier.fromASN1Sequence(ASN1Utils.getSequence(obj));
        }
        throw new IllegalArgumentException("Illegal argument in getInstance: " + obj.getClass().getName());
    }

    /**
     * Attempts to parse the given ASN1Sequence.
     * @param seq An ASN1Sequence
     * @return HashedCertificateIdentifier
     */
    public static HashedCertificateIdentifier fromASN1Sequence(@NonNull ASN1Sequence seq) {
        if (seq.size() != HashedCertificateIdentifier.SEQUENCE_SIZE) {
            throw new IllegalArgumentException("Bad sequence size: " + seq.size());
        }

        List<ASN1Object> untaggedElements = ASN1Utils.requireUntagged(seq, SEQUENCE_SIZE);

        HashedCertificateIdentifier.HashedCertificateIdentifierBuilder builder = HashedCertificateIdentifier.builder()
                .hashAlgorithm(AlgorithmIdentifier.getInstance(ASN1Utils.getSequence(untaggedElements.get(0))))
                .hashOverSignatureValue(ASN1Utils.getOctetString(untaggedElements.get(1)));

        return builder.build();
    }

    /**
     * The identifier of an attribute certificate: SHA-384 over its signature value.
     * @param ac the certificate
     * @return the identifier
     */
    public static final HashedCertificateIdentifier fromAC(X509AttributeCertificateHolder ac) {
        return overSignature(ac.getSignature());
    }

    /**
     * The identifier of a public key certificate: SHA-384 over its signature value.
     * @param pkc the certificate
     * @return the identifier
     */
    public static final HashedCertificateIdentifier fromPKC(X509CertificateHolder pkc) {
        return overSignature(pkc.getSignature());
    }

    /**
     * SHA-384 over a certificate's signature value.
     */
    private static HashedCertificateIdentifier overSignature(byte[] signature) {
        return HashedCertificateIdentifier.builder()
                .hashAlgorithm(HashAlgorithm.SHA384.identifier())
                .hashOverSignatureValue(new DEROctetString(HashAlgorithm.SHA384.digest(signature)))
                .build();
    }

    /**
     * @return This object as an ASN1Sequence
     */
    public ASN1Primitive toASN1Primitive() {
        ASN1EncodableVector vec = new ASN1EncodableVector();
        vec.add(hashAlgorithm);
        vec.add(hashOverSignatureValue);
        return new DERSequence(vec);
    }
}

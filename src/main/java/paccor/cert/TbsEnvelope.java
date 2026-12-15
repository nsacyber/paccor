package paccor.cert;

import paccor.cli.ClientExitCodes;
import com.fasterxml.jackson.annotation.JsonAlias;
import com.fasterxml.jackson.annotation.JsonFormat;
import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonInclude;
import paccor.crypto.HashAlgorithm;
import paccor.exception.JsonException;
import paccor.exception.PaccorException;
import java.io.File;
import java.math.BigInteger;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.Optional;
import paccor.json.ObjectMapperFactory;
import lombok.Builder;
import lombok.Data;
import lombok.NonNull;
import lombok.extern.jackson.Jacksonized;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.AttributeCertificateInfo;
import org.bouncycastle.asn1.x509.TBSCertificate;
import org.bouncycastle.util.encoders.Base64;
import org.bouncycastle.util.encoders.Hex;

/**
 * The to-be-signed form of a platform certificate, as JSON: the DER of the TBSCertificate or AttributeCertificateInfo,
 * the signature algorithm, and the information model it was built from. {@code assemble} signs it.
 */
@Builder(toBuilder = true)
@Data
@Jacksonized
@JsonFormat(with = JsonFormat.Feature.ACCEPT_CASE_INSENSITIVE_PROPERTIES)
@JsonIgnoreProperties(ignoreUnknown = true)
public class TbsEnvelope {
    // Written as "kind", like CertKind and --cert-kind; "type", the name before, is still read.
    @JsonAlias("type")
    private CertKind kind; // AC or PKC
    /**
     * Creates a new TbsEnvelope.
     * @param kind AC or PKC
     * @param certSpecVersion V1_0, V1_1, or V2_0 (defaults to V2_0)
     * @param tbsDerB64 Base64 DER of ACINFO or TBSCertificate
     * @param sigAlgDerB64 Base64 DER AlgorithmIdentifier
     * @param sha256OfTbs the SHA-256 of tbs; optional
     * @param platformInfoJson JSON(PlatformCertificateInformationModel)
     */
    public TbsEnvelope(
            CertKind kind,
            CertSpecVersion certSpecVersion,
            String tbsDerB64,
            String sigAlgDerB64,
            String sha256OfTbs,
            String platformInfoJson) {
        this.kind = kind;
        this.certSpecVersion = certSpecVersion;
        this.tbsDerB64 = tbsDerB64;
        this.sigAlgDerB64 = sigAlgDerB64;
        this.sha256OfTbs = sha256OfTbs;
        this.platformInfoJson = platformInfoJson;
    }

    /**
     * Creates a new TbsEnvelope with no fields set. Use {@code builder()} to make one with values.
     */
    public TbsEnvelope() {
    }

    private CertSpecVersion certSpecVersion; // V1_0, V1_1, or V2_0 (defaults to V2_0)
    private String tbsDerB64;            // Base64 DER of ACINFO or TBSCertificate
    private String sigAlgDerB64;         // Base64 DER AlgorithmIdentifier
    private String sha256OfTbs;          // optional

    // Canonical model snapshot for certificate contents; single source of truth for issuer/subject/holder data.
    @JsonInclude(JsonInclude.Include.NON_NULL)
    private String platformInfoJson;     // JSON(PlatformCertificateInformationModel)

    /**
     * Reads an envelope from a JSON file.
     * @param filename the file
     * @return the envelope
     * @throws JsonException if the file is not a valid envelope
     */
    public static final TbsEnvelope read(@NonNull final String filename) throws JsonException {
        return read(Path.of(filename).toFile());
    }

    /**
     * Reads an envelope from a JSON file.
     * @param jsonFile the file
     * @return the envelope
     * @throws JsonException if the file is not a valid envelope
     */
    public static final TbsEnvelope read(@NonNull final File jsonFile) throws JsonException {
        return ObjectMapperFactory.fromJson(jsonFile, TbsEnvelope.class);
    }

    /**
     * The signature algorithm the envelope records.
     * @return the algorithm, or null if none is recorded
     * @throws PaccorException if the recorded value is not a DER AlgorithmIdentifier
     */
    public AlgorithmIdentifier decodeAlgId() throws PaccorException {
        if (this.getSigAlgDerB64() == null) {
            return null;
        }
        AlgorithmIdentifier algId;
        try {
            algId = AlgorithmIdentifier.getInstance(ASN1Primitive.fromByteArray(Base64.decode(this.getSigAlgDerB64())));
        } catch (Exception e) {
            throw new PaccorException(ClientExitCodes.RUNTIME_ERROR, e);
        }
        return algId;
    }

    /**
     * Compares {@code sha256OfTbs}, when present, with the SHA-256 of the given TBS bytes.
     *
     * @param tbs the decoded TBS bytes
     * @return true if no digest is recorded or it matches; false if it is malformed or differs
     */
    public boolean tbsDigestMatches(byte[] tbs) {
        return Optional.ofNullable(this.getSha256OfTbs())
                .map(String::strip)
                .map(expected -> {
                    try {
                        return MessageDigest.isEqual(Hex.decodeStrict(expected), HashAlgorithm.SHA256.digest(tbs));
                    } catch (Exception e) {
                        return false;
                    }
                })
                .orElse(true);
    }

    /**
     * Reads the signature AlgorithmIdentifier inside the TBS structure for this envelope's kind.
     *
     * @param tbs the decoded TBS bytes
     * @return the inner signature algorithm, or empty if the TBS does not parse as the envelope's kind
     */
    public Optional<AlgorithmIdentifier> decodeInnerSignatureAlgId(byte[] tbs) {
        try {
            return Optional.ofNullable(switch (this.getKind()) {
                case PKC -> TBSCertificate.getInstance(ASN1Primitive.fromByteArray(tbs)).getSignature();
                case AC -> AttributeCertificateInfo.getInstance(ASN1Primitive.fromByteArray(tbs)).getSignature();
                case null -> null;
            });
        } catch (Exception e) {
            return Optional.empty();
        }
    }

    /**
     * Reads the serial number inside the TBS structure.
     *
     * @param tbs the decoded TBS bytes
     * @return the serial number, or empty if the TBS does not parse as the expected kind of certificate
     */
    public Optional<BigInteger> decodeSerialNumber(byte[] tbs) {
        try {
            return Optional.ofNullable(switch (this.getKind()) {
                case PKC -> TBSCertificate.getInstance(ASN1Primitive.fromByteArray(tbs)).getSerialNumber();
                case AC -> AttributeCertificateInfo.getInstance(ASN1Primitive.fromByteArray(tbs)).getSerialNumber();
                case null -> null;
            }).map(ASN1Integer::getValue);
        } catch (Exception e) {
            return Optional.empty();
        }
    }

    /**
     * The to-be-signed bytes.
     * @return the DER of the TBS structure; empty if none is recorded
     */
    public byte[] decode() {
        return Optional.ofNullable(this.getTbsDerB64())
                .map(Base64::decode)
                .orElse(new byte[0]);
    }
}

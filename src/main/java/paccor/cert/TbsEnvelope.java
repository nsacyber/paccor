package paccor.cert;

import paccor.cli.ClientExitCodes;
import com.fasterxml.jackson.annotation.JsonFormat;
import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonInclude;
import paccor.crypto.HashAlgorithm;
import paccor.exception.JsonException;
import paccor.exception.PaccorException;
import java.io.File;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.Optional;
import paccor.json.ObjectMapperFactory;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;
import lombok.NonNull;
import lombok.extern.jackson.Jacksonized;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.AttributeCertificateInfo;
import org.bouncycastle.asn1.x509.TBSCertificate;
import org.bouncycastle.util.encoders.Base64;
import org.bouncycastle.util.encoders.Hex;

@AllArgsConstructor
@NoArgsConstructor
@Builder(toBuilder = true)
@Data
@Jacksonized
@JsonFormat(with = JsonFormat.Feature.ACCEPT_CASE_INSENSITIVE_PROPERTIES)
@JsonIgnoreProperties(ignoreUnknown = true)
public class TbsEnvelope {
    private CertKind type; // AC or PKC
    private CertSpecVersion certSpecVersion; // V1_0, V1_1, or V2_0 (defaults to V2_0)
    private String tbsDerB64;            // Base64 DER of ACINFO or TBSCertificate
    private String sigAlgDerB64;         // Base64 DER AlgorithmIdentifier
    private String sha256OfTbs;          // optional

    // Canonical model snapshot for certificate contents; single source of truth for issuer/subject/holder data.
    @JsonInclude(JsonInclude.Include.NON_NULL)
    private String platformInfoJson;     // JSON(PlatformCertificateInformationModel)

    public static final TbsEnvelope read(@NonNull final String filename) throws JsonException {
        return read(Path.of(filename).toFile());
    }

    public static final TbsEnvelope read(@NonNull final File jsonFile) throws JsonException {
        return ObjectMapperFactory.fromJson(jsonFile, TbsEnvelope.class);
    }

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
     * Reads the signature AlgorithmIdentifier inside the TBS structure for this envelope's type.
     *
     * @param tbs the decoded TBS bytes
     * @return the inner signature algorithm, or empty if the TBS does not parse as the envelope's type
     */
    public Optional<AlgorithmIdentifier> decodeInnerSignatureAlgId(byte[] tbs) {
        try {
            return Optional.ofNullable(switch (this.getType()) {
                case PKC -> TBSCertificate.getInstance(ASN1Primitive.fromByteArray(tbs)).getSignature();
                case AC -> AttributeCertificateInfo.getInstance(ASN1Primitive.fromByteArray(tbs)).getSignature();
                case null -> null;
            });
        } catch (Exception e) {
            return Optional.empty();
        }
    }

    public byte[] decode() {
        return Optional.ofNullable(this.getTbsDerB64())
                .map(Base64::decode)
                .orElse(new byte[0]);
    }
}

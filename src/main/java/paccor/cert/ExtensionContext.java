package paccor.cert;

import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NonNull;
import org.bouncycastle.asn1.ASN1Boolean;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.x509.Extension;
import paccor.tcg.credential.ASN1Utils;
import paccor.tcg.credential.EnumWithStringValue;

/**
 * The extensions paccor reads and writes, with their OIDs, display names and whether paccor marks them critical.
 */
@AllArgsConstructor
@Getter
public enum ExtensionContext implements EnumWithStringValue {
    /**
     * Authority Information Access (RFC 5280).
     */
    authorityInfoAccess(Extension.authorityInfoAccess.getId(), "Authority Info Access", false),
    /**
     * Authority Key Identifier (RFC 5280).
     */
    authorityKeyIdentifier(Extension.authorityKeyIdentifier.getId(), "Authority Key Identifier", false),
    /**
     * Basic Constraints (RFC 5280).
     */
    basicConstraints(Extension.basicConstraints.getId(), "Basic Constraints", true),
    /**
     * CRL Distribution Points (RFC 5280).
     */
    cRLDistributionPoints(Extension.cRLDistributionPoints.getId(), "CRL Distribution", false),
    /**
     * Certificate Policies (RFC 5280).
     */
    certificatePolicies(Extension.certificatePolicies.getId(), "Certificate Policies", false),
    /**
     * Extended Key Usage (RFC 5280).
     */
    extendedKeyUsage(Extension.extendedKeyUsage.getId(), "Extended Key Usage", false),
    /**
     * Key Usage (RFC 5280).
     */
    keyUsage(Extension.keyUsage.getId(), "Key Usage", true),
    /**
     * Subject Alternative Name (RFC 5280), which carries the platform identifiers.
     */
    subjectAlternativeName(Extension.subjectAlternativeName.getId(), "Subject Alternative Names", false),
    /**
     * Subject Directory Attributes (RFC 5280), which carries the platform attributes in a platform key certificate.
     */
    subjectDirectoryAttributes(Extension.subjectDirectoryAttributes.getId(), "Subject Directory Attributes", false),
    /**
     * Subject Key Identifier (RFC 5280).
     */
    subjectKeyIdentifier(Extension.subjectKeyIdentifier.getId(), "Subject Key Identifier", false),
    /**
     * Targeting Information (RFC 5755).
     */
    targetInformation(Extension.targetInformation.getId(), "Targeting Information", true);

    @NonNull
    private final String value;
    @NonNull
    private final String displayName;
    private final boolean critical;

    /**
     * The Extension OID.
     * @return {@link ASN1ObjectIdentifier}
     */
    public final ASN1ObjectIdentifier getOid() {
        return new ASN1ObjectIdentifier(value);
    }

    /**
     * Criticality of the extension.
     * @return True/false
     */
    public final boolean isCritical() {
        return critical;
    }

    /**
     * Criticality of the extension.
     * @return ASN1Boolean
     */
    public final ASN1Boolean isCriticalAsn1() {
        return ASN1Utils.getBoolean(critical);
    }

}

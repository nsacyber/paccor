package paccor.cert;

import java.util.Optional;
import paccor.model.CertificateReference;
import paccor.model.PlatformCertificateInformationModel;
import paccor.normalization.PlatformConfigurationNormalizer;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import paccor.tcg.credential.TCGCredentialType;
import paccor.tcg.credential.TCGObjectIdentifier;

/**
 * Maps between certificate types (base, delta, rebase) and the TCG key purpose and trait category OIDs that
 * identify them.
 */
public final class CertTypeResolver {
    private CertTypeResolver() {}

    /**
     * The tcgCredentialType value for a certificate: the tcg-kp key purpose of a platform attribute certificate or a
     * platform key certificate of that type.
     * @param kind attribute certificate or public key certificate
     * @param type base, delta or rebase
     * @return the key purpose OID, or null if either argument is null
     */
    public static ASN1ObjectIdentifier toOid(CertKind kind, CertType type) {
        if (kind == null || type == null) return null;
        return switch (kind) {
            case AC -> switch (type) {
                case BASE -> TCGObjectIdentifier.tcgKpPlatformAttributeCertificate;
                case DELTA -> TCGObjectIdentifier.tcgKpDeltaPlatformAttributeCertificate;
                case REBASE -> TCGObjectIdentifier.tcgKpAdditionalPlatformAttributeCertificate;
            };
            case PKC -> switch (type) {
                case BASE -> TCGObjectIdentifier.tcgKpPlatformKeyCertificate;
                case DELTA -> TCGObjectIdentifier.tcgKpDeltaPlatformKeyCertificate;
                case REBASE -> TCGObjectIdentifier.tcgKpAdditionalPlatformKeyCertificate;
            };
        };
    }

    /**
     * The certificate type a tcg-kp key purpose identifies.
     * @param oid the key purpose, possibly null
     * @return the type, or null if the OID is not a platform certificate key purpose
     */
    public static CertType fromOid(ASN1ObjectIdentifier oid) {
        if (oid == null) return null;
        if (TCGObjectIdentifier.tcgKpDeltaPlatformAttributeCertificate.equals(oid)
                || TCGObjectIdentifier.tcgKpDeltaPlatformKeyCertificate.equals(oid)) {
            return CertType.DELTA;
        }
        if (TCGObjectIdentifier.tcgKpAdditionalPlatformAttributeCertificate.equals(oid)
                || TCGObjectIdentifier.tcgKpAdditionalPlatformKeyCertificate.equals(oid)) {
            return CertType.REBASE;
        }
        if (TCGObjectIdentifier.tcgKpPlatformAttributeCertificate.equals(oid)
                || TCGObjectIdentifier.tcgKpPlatformKeyCertificate.equals(oid)) {
            return CertType.BASE;
        }
        return null;
    }

    /**
     * Whether a key purpose identifies a base platform certificate.
     * @param oid the key purpose
     * @return true for a base platform attribute or key certificate
     */
    public static boolean isBaseOid(ASN1ObjectIdentifier oid) {
        CertType type = fromOid(oid);
        return type == CertType.BASE;
    }

    /**
     * Whether a key purpose identifies a delta platform certificate.
     * @param oid the key purpose
     * @return true for a delta platform attribute or key certificate
     */
    public static boolean isDeltaOid(ASN1ObjectIdentifier oid) {
        CertType type = fromOid(oid);
        return type == CertType.DELTA;
    }

    /**
     * Whether a key purpose identifies a rebase platform certificate.
     * @param oid the key purpose
     * @return true for a rebase platform attribute or key certificate
     */
    public static boolean isRebaseOid(ASN1ObjectIdentifier oid) {
        CertType type = fromOid(oid);
        return type == CertType.REBASE;
    }

    /**
     * Infers the type of the certificate a model describes: from its tcgCredentialType, else delta if it is marked as a
     * delta or has component status traits, else rebase if it lists previous platform certificates, else base.
     * @param pi the model, possibly null
     * @return the type; null for null
     */
    public static CertType inferCertType(PlatformCertificateInformationModel pi) {
        if (pi == null) return null;
        if (pi.getTcgCredentialType() != null) {
            CertType fromAttr = fromOid(pi.getTcgCredentialType().getCertificateType());
            if (fromAttr != null) return fromAttr;
        }
        if (Boolean.TRUE.equals(pi.getIsDelta())) {
            return CertType.DELTA;
        }
        if (PlatformConfigurationNormalizer.hasStatusTraits(pi.getPlatformConfiguration())) {
            return CertType.DELTA;
        }
        if (pi.getPreviousPlatformCertificates() != null && !pi.getPreviousPlatformCertificates().isEmpty()) {
            return CertType.REBASE;
        }
        return CertType.BASE;
    }

    /**
     * The tcgCredentialType attribute for a new certificate. Version 1.0 certificates do not carry one.
     * @param pi the model, used to infer the type when there is no override
     * @param outputType attribute certificate or public key certificate
     * @param override the type requested on the command line, or null
     * @param specVersion the specification version of the certificate
     * @return the attribute, or null for version 1.0
     */
    public static TCGCredentialType resolveTcgCredentialType(
            PlatformCertificateInformationModel pi,
            CertKind outputType,
            CertType override,
            CertSpecVersion specVersion) {
        if (specVersion == CertSpecVersion.V1_0) {
            return null;
        }
        CertType type = (override != null) ? override : inferCertType(pi);
        ASN1ObjectIdentifier oid = toOid(outputType, type);
        return oid != null ? new TCGCredentialType(oid) : null;
    }

    /**
     * Set the TCG credential type and delta flag on the model for the certificate being generated.
     * @param pi platform model
     * @param profile specification version and output kind
     * @param override certificate type requested on the command line, or null to infer it
     * @throws IllegalArgumentException if the specification version does not support the certificate type
     */
    public static void applyDefaults(PlatformCertificateInformationModel pi, CertificateProfile profile, CertType override) {
        CertType effectiveType = Optional.ofNullable(override).orElseGet(() -> inferCertType(pi));
        boolean supports = supportsCertType(profile.specVersion(), effectiveType);
        if (!supports) {
            throw new IllegalArgumentException(profile.specVersion() + " does not support " + effectiveType + " certificates.");
        }
        TCGCredentialType resolved = resolveTcgCredentialType(pi, profile.outputType(), override, profile.specVersion());

        if (resolved != null || profile.specVersion() == CertSpecVersion.V1_0) {
            pi.setTcgCredentialType(resolved);
        }
        pi.setIsDelta(deltaFlag(pi, profile, override));
    }

    private static Boolean deltaFlag(PlatformCertificateInformationModel pi, CertificateProfile profile, CertType override) {
        if (profile.specVersion() == CertSpecVersion.V1_0) {
            return Boolean.FALSE;
        }
        return Optional.ofNullable(pi.getTcgCredentialType())
                .map(type -> isDeltaOid(type.getCertificateType()))
                .or(() -> Optional.ofNullable(pi.getIsDelta()))
                .orElseGet(() -> isDeltaCredential(pi, profile.outputType(), override));
    }

    /**
     * Whether a specification version supports a certificate type. Version 1.0 has only base certificates.
     * @param specVersion the specification version
     * @param certType the certificate type, possibly null
     * @return true if the type can be generated for the version
     */
    public static boolean supportsCertType(CertSpecVersion specVersion, CertType certType) {
        if (specVersion != CertSpecVersion.V1_0 || certType == null) {
            return true;
        }
        return certType == CertType.BASE;
    }

    /**
     * Whether the certificate a model describes is a delta platform certificate.
     * @param pi the model, possibly null
     * @param outputType attribute certificate or public key certificate
     * @param override the type requested on the command line, or null
     * @return true for a delta certificate
     */
    public static boolean isDeltaCredential(PlatformCertificateInformationModel pi, CertKind outputType, CertType override) {
        ASN1ObjectIdentifier oid = null;
        if (pi != null && pi.getTcgCredentialType() != null) {
            oid = pi.getTcgCredentialType().getCertificateType();
        }
        if (oid == null) {
            CertType type = (override != null) ? override : inferCertType(pi);
            oid = toOid(outputType, type);
        }
        return isDeltaOid(oid);
    }

    /**
     * The trait category that identifies a certificate of this type among previous platform certificates.
     * @param type the certificate type, possibly null
     * @return tcg-tr-cat-PlatformCertificate, tcg-tr-cat-DeltaPlatformCertificate or
     *         tcg-tr-cat-RebasePlatformCertificate; null for null
     */
    public static ASN1ObjectIdentifier toTraitCategory(CertType type) {
        if (type == null) return null;
        return switch (type) {
            case BASE -> TCGObjectIdentifier.tcgTrCatPlatformCertificate;
            case DELTA -> TCGObjectIdentifier.tcgTrCatDeltaPlatformCertificate;
            case REBASE -> TCGObjectIdentifier.tcgTrCatRebasePlatformCertificate;
        };
    }

    /**
     * The trait category that identifies a certificate among previous platform certificates.
     * @param certificate the certificate, possibly null
     * @return the category, or null if it is not known
     */
    public static ASN1ObjectIdentifier toTraitCategory(PlatformCertificate certificate) {
        if (certificate == null) {
            return null;
        }
        return toTraitCategory(certificate.getCertType());
    }

    /**
     * A reference to a certificate, with the trait category of its type.
     * @param certificate the certificate, possibly null
     * @return the reference; null for null
     */
    public static CertificateReference toReference(PlatformCertificate certificate) {
        if (certificate == null) {
            return null;
        }
        ASN1ObjectIdentifier category = toTraitCategory(certificate);
        if (category == null) {
            category = TCGObjectIdentifier.tcgTrCatPlatformCertificate;
        }
        return certificate.toReference(category);
    }
}

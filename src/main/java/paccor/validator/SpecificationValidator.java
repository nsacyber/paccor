package paccor.validator;

import paccor.cert.PlatformCertificate;
import paccor.cert.CertSpecVersion;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import paccor.tcg.credential.TCGObjectIdentifier;
import paccor.tcg.credential.TCGSpecificationVersion;

/**
 * Checks that a platform certificate follows the version of the TCG Platform Certificate Profile it declares in its
 * tcgCredentialSpecification attribute. The version a certificate follows is the version of its platform configuration
 * attribute; a certificate without one is held to the version it declares.
 */
public final class SpecificationValidator {
    private SpecificationValidator() {}

    /**
     * Checks a certificate against the specification it declares.
     * @param certificate the certificate, possibly null
     * @return the report
     */
    public static SpecificationValidationReport validate(PlatformCertificate certificate) {
        if (certificate == null) {
            return validate(null, null, Optional.empty());
        }
        CertSpecVersion actual = certificate.actualSpecVersion();
        TCGSpecificationVersion declared = certificate.declaredSpecification();
        Optional<String> malformed = certificate.attributeDecodeFailure(
                TCGObjectIdentifier.tcgAtTcgCredentialSpecification, TCGSpecificationVersion::getInstance);
        return validate(actual, declared, malformed);
    }

    private static SpecificationValidationReport validate(CertSpecVersion actual, TCGSpecificationVersion declared,
                                                          Optional<String> malformed) {
        List<String> issues = new ArrayList<>();
        CertSpecVersion expected = CertSpecVersion.fromTcgSpecVersion(declared);

        if (declared == null) {
            issues.add(malformed
                    .map(reason -> "Certificate has a TCG credential specification attribute that could not be decoded: " + reason)
                    .orElse("Certificate is missing required TCG credential specification attribute."));
        }
        if (declared != null && expected == null) {
            issues.add("Declared TCG credential specification " + declared.describe()
                    + " is not mapped to a supported certificate family.");
        }
        if (actual == null && expected == null) {
            issues.add("Could not infer certificate specification version from platform configuration attributes.");
        }
        if (actual != null && expected != null && actual != expected) {
            issues.add("Certificate encodes " + actual + " semantics, but expected " + expected + ".");
        }

        return new SpecificationValidationReport(issues.isEmpty(), actual, expected, issues);
    }
}

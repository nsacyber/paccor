package paccor.validator;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.function.Function;
import java.util.stream.Stream;
import org.bouncycastle.asn1.ASN1IA5String;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.ASN1UTF8String;
import org.bouncycastle.asn1.x509.CertificatePolicies;
import org.bouncycastle.asn1.x509.DisplayText;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.PolicyQualifierId;
import org.bouncycastle.asn1.x509.PolicyQualifierInfo;
import org.bouncycastle.asn1.x509.UserNotice;
import paccor.cert.PlatformCertificate;
import paccor.cert.CertSpecVersion;
import paccor.tcg.credential.TCGObjectIdentifier;
import paccor.tcg.credential.TCGSpecificationVersion;

/**
 * Checks that a platform certificate follows the version of the TCG Platform Certificate Profile it declares in its
 * tcgCredentialSpecification attribute. The version a certificate follows is the version of its platform configuration
 * attribute; a certificate without one is held to the version it declares.
 */
public final class SpecificationValidator {

    /**
     * The explicit text of the userNotice policy qualifier every platform certificate carries.
     */
    public static final String USER_NOTICE_TEXT = "TCG Trusted Platform Endorsement";

    private static final Set<String> HTTP_SCHEMES = Set.of("http", "https");

    private SpecificationValidator() {}

    /**
     * Checks a certificate against the specification it declares.
     * @param certificate the certificate, possibly null
     * @return the report
     */
    public static SpecificationValidationReport validate(PlatformCertificate certificate) {
        if (certificate == null) {
            return validate(null, null, Optional.empty(), List.of());
        }
        CertSpecVersion actual = certificate.actualSpecVersion();
        TCGSpecificationVersion declared = certificate.declaredSpecification();
        Optional<String> malformed = certificate.attributeDecodeFailure(
                TCGObjectIdentifier.tcgAtTcgCredentialSpecification, TCGSpecificationVersion::getInstance);
        CertSpecVersion version = Optional.ofNullable(CertSpecVersion.fromTcgSpecVersion(declared)).orElse(actual);
        return validate(actual, declared, malformed, policyIssues(certificate, version));
    }

    private static SpecificationValidationReport validate(CertSpecVersion actual, TCGSpecificationVersion declared,
                                                          Optional<String> malformed, List<String> policyIssues) {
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
        issues.addAll(policyIssues);

        return new SpecificationValidationReport(issues.isEmpty(), actual, expected, issues);
    }

    /**
     * Checks the certificatePolicies extension. Platform Certificate Profile 1.1, sections 3.2.7 and 3.3.7, describes
     * it without normative terms, and only its userNotice is required:
     * <pre>
     * Assign "critical" the value FALSE. Assign policyIdentifier at least one object identifier. Assign the cPSuri
     * policy qualifier the value of an HTTP URL at which a plain language version of the platform endorsement
     * entity's certificate policy could be obtained. Assign the explicit text userNotice policy qualifier the value
     * "TCG Trusted Platform Endorsement".
     * </pre>
     * Version 2.1, section 3.3.10, makes the rest a requirement for version 2.0 and later:
     * <pre>
     * The critical field of the certificatePolicies extension SHALL be FALSE.
     * At least one policyInformation field SHALL be present and SHALL contain a cPSuri, identified by the id-qt-cps
     * OID in the policyQualifierId field, and a userNotice, identified by the id-qt-unotice OID in the
     * policyQualifierId field.
     * The cPSuri field SHALL contain an HTTP URL at which a plain language version of the platform endorsement
     * entity's certificate policy could be obtained.
     * The explicitText field of userNotice SHALL contain "TCG Trusted Platform Endorsement" encoded as a UTF8String.
     * </pre>
     * @param certificate the certificate
     * @param version the profile version the certificate follows
     * @return the problems found; empty when one policy meets every requirement
     */
    private static List<String> policyIssues(PlatformCertificate certificate, CertSpecVersion version) {
        Extension extension = certificate.getExtension(Extension.certificatePolicies);
        if (extension == null) {
            return List.of("Certificate is missing the required certificatePolicies extension.");
        }
        boolean version2 = version == CertSpecVersion.V2_0;
        List<String> issues = new ArrayList<>();
        if (version2 && extension.isCritical()) {
            issues.add("The certificatePolicies extension SHALL be non-critical.");
        }
        List<List<String>> candidates;
        try {
            candidates = Stream.of(CertificatePolicies.getInstance(extension.getParsedValue()).getPolicyInformation())
                    .map(policy -> qualifiers(policy.getPolicyQualifiers()))
                    .filter(qualifiers -> !withId(qualifiers, PolicyQualifierId.id_qt_unotice).isEmpty()
                            && (!version2 || !withId(qualifiers, PolicyQualifierId.id_qt_cps).isEmpty()))
                    .map(qualifiers -> qualifierIssues(qualifiers, version2))
                    .toList();
        } catch (RuntimeException e) {
            issues.add("The certificatePolicies extension could not be decoded: " + e.getMessage());
            return issues;
        }
        if (candidates.isEmpty()) {
            issues.add(version2
                    ? "No policy in the certificatePolicies extension has both a cPSuri and a userNotice qualifier."
                    : "No policy in the certificatePolicies extension has a userNotice qualifier.");
        } else if (candidates.stream().noneMatch(List::isEmpty)) {
            candidates.stream().flatMap(List::stream).distinct().forEach(issues::add);
        }
        return issues;
    }

    private static List<String> qualifierIssues(List<PolicyQualifierInfo> qualifiers, boolean version2) {
        Stream<String> cps = withId(qualifiers, PolicyQualifierId.id_qt_cps).stream()
                .filter(_ -> version2)
                .filter(qualifier -> decode(qualifier, ASN1IA5String::getInstance)
                        .map(ASN1IA5String::getString)
                        .filter(SpecificationValidator::isHttpUrl)
                        .isEmpty())
                .map(qualifier -> "The cPSuri policy qualifier SHALL be an HTTP URL, not " + qualifier.getQualifier() + ".");
        Stream<String> notices = withId(qualifiers, PolicyQualifierId.id_qt_unotice).stream()
                .flatMap(qualifier -> decode(qualifier, UserNotice::getInstance)
                        .map(UserNotice::getExplicitText)
                        .map(explicitText -> noticeIssue(explicitText, version2))
                        .orElseGet(() -> Optional.of("The userNotice policy qualifier SHALL have the explicit text \""
                                + USER_NOTICE_TEXT + "\"."))
                        .stream());
        return Stream.concat(cps, notices).toList();
    }

    private static Optional<String> noticeIssue(DisplayText explicitText, boolean utf8Required) {
        if (!USER_NOTICE_TEXT.equals(explicitText.getString())) {
            return Optional.of("The userNotice explicit text SHALL be \"" + USER_NOTICE_TEXT + "\", not \""
                    + explicitText.getString() + "\".");
        }
        if (utf8Required && !(explicitText.toASN1Primitive() instanceof ASN1UTF8String)) {
            return Optional.of("The userNotice explicit text SHALL be encoded as a UTF8String.");
        }
        return Optional.empty();
    }

    private static List<PolicyQualifierInfo> qualifiers(ASN1Sequence sequence) {
        return Optional.ofNullable(sequence).stream()
                .flatMap(qualifiers -> Stream.of(qualifiers.toArray()))
                .map(PolicyQualifierInfo::getInstance)
                .toList();
    }

    private static List<PolicyQualifierInfo> withId(List<PolicyQualifierInfo> qualifiers, PolicyQualifierId id) {
        return qualifiers.stream().filter(qualifier -> id.equals(qualifier.getPolicyQualifierId())).toList();
    }

    private static <T> Optional<T> decode(PolicyQualifierInfo qualifier, Function<Object, T> decoder) {
        try {
            return Optional.ofNullable(qualifier.getQualifier()).map(decoder);
        } catch (RuntimeException e) {
            return Optional.empty();
        }
    }

    private static boolean isHttpUrl(String value) {
        try {
            URI uri = new URI(value);
            return uri.getHost() != null && Optional.ofNullable(uri.getScheme())
                    .map(scheme -> scheme.toLowerCase(Locale.ROOT))
                    .filter(HTTP_SCHEMES::contains)
                    .isPresent();
        } catch (URISyntaxException e) {
            return false;
        }
    }
}

package paccor.diagnostics;

import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Vector;
import java.util.function.Function;
import java.util.function.Supplier;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.ASN1Set;
import org.bouncycastle.asn1.ASN1String;
import org.bouncycastle.asn1.DERIA5String;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.ASN1TaggedObject;
import org.bouncycastle.asn1.x500.AttributeTypeAndValue;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.Attribute;
import org.bouncycastle.asn1.x509.AuthorityInformationAccess;
import org.bouncycastle.asn1.x509.AuthorityKeyIdentifier;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.CRLDistPoint;
import org.bouncycastle.asn1.x509.CertificatePolicies;
import org.bouncycastle.asn1.x509.ExtendedKeyUsage;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.Extensions;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.asn1.x509.PolicyInformation;
import org.bouncycastle.asn1.x509.SubjectDirectoryAttributes;
import org.bouncycastle.asn1.x509.SubjectKeyIdentifier;
import org.bouncycastle.asn1.x509.TargetInformation;
import paccor.cert.PlatformCertificate;
import paccor.cert.SubjectAlternativeNameHelper;
import paccor.io.EncodedObjectReader;
import paccor.io.DecodedBlock;
import paccor.tcg.credential.ASN1Utils;
import paccor.tcg.credential.Definitions;
import paccor.tcg.credential.OidNames;
import paccor.tcg.credential.PlatformConfiguration;
import paccor.tcg.credential.PlatformConfigurationV2;
import paccor.tcg.credential.PlatformConfigurationV3;
import paccor.tcg.credential.TBBSecurityAssertions;
import paccor.tcg.credential.TCGCredentialType;
import paccor.tcg.credential.TCGObjectIdentifier;
import paccor.tcg.credential.TCGPlatformSpecification;
import paccor.tcg.credential.TCGSpecificationVersion;
import paccor.tcg.credential.TCPASpecVersion;
import paccor.tcg.credential.TPMSecurityAssertions;
import paccor.tcg.credential.TPMSpecification;
import paccor.tcg.credential.TraitCollection;
import paccor.tcg.credential.TraitMap;
import paccor.tcg.credential.URIReference;
import paccor.validator.SpecificationValidationReport;
import paccor.validator.SpecificationValidator;

/**
 * <pre>
 * Structural diagnostics for platform certificate data:
 *   - which DER/PEM blocks were found
 *   - every attribute and extension with its OID and whether paccor could decode it
 *   - the subject alternative name entries and whether each is a platform field
 *   - and the specification check.
 * Decoding errors are reported rather than thrown.
 * The report is hopefully useful when a certificate does not parse cleanly.
 * </pre>
 */
public final class CertificateDiagnostics {
    private static final Map<ASN1ObjectIdentifier, Function<Object, String>> ATTRIBUTE_DECODERS = Map.ofEntries(
            Map.entry(TCGObjectIdentifier.tcgAtTcgPlatformSpecification,
                    value -> "version " + TCGPlatformSpecification.getInstance(value).getVersion().describe()),
            Map.entry(TCGObjectIdentifier.tcgAtTcgCredentialSpecification,
                    value -> TCGSpecificationVersion.getInstance(value).describe()),
            Map.entry(TCGObjectIdentifier.tcgAtTcgCredentialType,
                    value -> OidNames.describe(TCGCredentialType.getInstance(value).getCertificateType())),
            Map.entry(TCGObjectIdentifier.tcgAtTbbSecurityAssertions,
                    value -> decoded(TBBSecurityAssertions.getInstance(value))),
            Map.entry(TCGObjectIdentifier.tcgAtTbbSecurityAssertionsV3, CertificateDiagnostics::traitCount),
            Map.entry(TCGObjectIdentifier.tcgAtPlatformConfigurationV1,
                    value -> componentCount(PlatformConfiguration.getInstance(value).getComponentIdentifiers())),
            Map.entry(TCGObjectIdentifier.tcgAtPlatformConfigurationV2,
                    value -> componentCount(PlatformConfigurationV2.getInstance(value).getComponentIdentifiers())),
            Map.entry(TCGObjectIdentifier.tcgAtPlatformConfigurationV3,
                    value -> componentCount(PlatformConfigurationV3.getInstance(value).getPlatformComponents())),
            Map.entry(TCGObjectIdentifier.tcgAtPlatformConfigUri,
                    value -> URIReference.getInstance(value).getUniformResourceIdentifier().getString()),
            Map.entry(TCGObjectIdentifier.tcgAtPreviousPlatformCertificates, CertificateDiagnostics::traitCount),
            Map.entry(TCGObjectIdentifier.tcgAtCryptographicAnchors, CertificateDiagnostics::traitCount),
            Map.entry(TCGObjectIdentifier.tcgAtPlatformOwnership, CertificateDiagnostics::traitCount),
            Map.entry(TCGObjectIdentifier.tcgAtManufacturingAssertions, CertificateDiagnostics::traitCount),
            Map.entry(TCGObjectIdentifier.tcgAtTpmSecurityAssertions, value -> decoded(TPMSecurityAssertions.getInstance(value))),
            Map.entry(TCGObjectIdentifier.tcgAtTpmSpecification, value -> decoded(TPMSpecification.getInstance(value))),
            Map.entry(TCGObjectIdentifier.tcgTcpaSpecVersion, value -> decoded(TCPASpecVersion.getInstance(value))),
            Map.entry(TCGObjectIdentifier.tcgAtTpmManufacturer, value -> ASN1Utils.getUTF8String(value).getString()),
            Map.entry(TCGObjectIdentifier.tcgAtTpmModel, value -> ASN1Utils.getUTF8String(value).getString()),
            Map.entry(TCGObjectIdentifier.tcgAtTpmVersion, value -> ASN1Utils.getUTF8String(value).getString()));

    private static final Map<ASN1ObjectIdentifier, Function<Object, String>> EXTENSION_DECODERS = Map.ofEntries(
            Map.entry(Extension.subjectAlternativeName,
                    value -> GeneralNames.getInstance(value).getNames().length + " name(s)"),
            Map.entry(Extension.certificatePolicies, value -> Arrays.stream(CertificatePolicies.getInstance(value).getPolicyInformation())
                    .map(PolicyInformation::getPolicyIdentifier)
                    .map(OidNames::describe)
                    .collect(Collectors.joining(", "))),
            Map.entry(Extension.subjectDirectoryAttributes,
                    value -> SubjectDirectoryAttributes.getInstance(value).getAttributes().size() + " attribute(s)"),
            Map.entry(Extension.authorityKeyIdentifier, value -> decoded(AuthorityKeyIdentifier.getInstance(value))),
            Map.entry(Extension.subjectKeyIdentifier, value -> decoded(SubjectKeyIdentifier.getInstance(value))),
            Map.entry(Extension.authorityInfoAccess, value -> decoded(AuthorityInformationAccess.getInstance(value))),
            Map.entry(Extension.cRLDistributionPoints, value -> decoded(CRLDistPoint.getInstance(value))),
            Map.entry(Extension.keyUsage, value -> decoded(KeyUsage.getInstance(value))),
            Map.entry(Extension.extendedKeyUsage, value -> Arrays.stream(ExtendedKeyUsage.getInstance(value).getUsages())
                    .map(usage -> OidNames.describe(usage.toOID()))
                    .collect(Collectors.joining(", "))),
            Map.entry(Extension.basicConstraints, value -> "cA=" + BasicConstraints.getInstance(value).isCA()),
            Map.entry(Extension.targetInformation, value -> decoded(TargetInformation.getInstance(value))));

    private CertificateDiagnostics() {}

    /**
     * How far paccor got with one field.
     */
    public enum Status {
        /**
         * paccor decoded the value.
         */
        DECODED,
        /**
         * paccor knows the field but could not decode the value.
         */
        FAILED,
        /**
         * paccor does not interpret this field.
         */
        NOT_INTERPRETED
    }

    /**
     * One attribute or extension.
     * @param oid field type
     * @param critical extension criticality; false for attributes
     * @param status decoding outcome
     * @param detail summary of the decoded value, or the decoding error
     */
    public record FieldDiagnostic(ASN1ObjectIdentifier oid, boolean critical, Status status, String detail) {
        /**
         * The entry as one line of the report.
         * @return the line, without indentation
         */
        public String line() {
            return OidNames.describe(oid) + (critical ? " critical" : "") + ": " + statusText(status)
                    + Optional.ofNullable(detail).filter(text -> !text.isBlank()).map(text -> " " + text).orElse("");
        }
    }

    /**
     * One subject alternative name entry. directoryName entries are listed per attribute.
     * @param form GeneralName form, such as directoryName or otherName
     * @param type attribute type or otherName type, if any
     * @param value readable value
     * @param status whether paccor uses the entry
     * @param detail explanation
     */
    public record NameDiagnostic(String form, ASN1ObjectIdentifier type, String value, Status status, String detail) {
        /**
         * The entry as one line of the report.
         * @return the line, without indentation
         */
        public String line() {
            return form + Optional.ofNullable(type).map(oid -> " " + OidNames.describe(oid)).orElse("")
                    + Optional.ofNullable(value).map(text -> " = \"" + text + "\"").orElse("")
                    + ": " + statusText(status) + Optional.ofNullable(detail).map(text -> " " + text).orElse("");
        }
    }

    /**
     * Everything the diagnostics found in one input.
     * @param blocks DER object or PEM blocks found in the input
     * @param certificate the platform certificate paccor selected, if any
     * @param attributes attributes of the selected certificate
     * @param extensions extensions of the selected certificate
     * @param subjectAlternativeNames subject alternative name entries of the selected certificate
     * @param platformTraits summary of the platform identifiers paccor extracts, or why extraction failed
     * @param specification specification check of the selected certificate
     * @param stringBounds strings in TCG attributes and the subject alternative name outside the specification's
     *                     SIZE (1..STRMAX) bound (SIZE (1..URIMAX) for IA5String); informational only
     */
    public record DiagnosticReport(
            List<DecodedBlock> blocks,
            Optional<PlatformCertificate> certificate,
            List<FieldDiagnostic> attributes,
            List<FieldDiagnostic> extensions,
            List<NameDiagnostic> subjectAlternativeNames,
            Optional<String> platformTraits,
            Optional<SpecificationValidationReport> specification,
            List<String> stringBounds) {

        /**
         * Formats the report for display.
         * @return the report as indented text lines
         */
        public List<String> lines() {
            Stream<String> input = Stream.concat(
                    Stream.of("Input: " + blocks.size() + " block(s)"),
                    blocks.stream().map(block -> "  " + block.describe()));
            Stream<String> selected = Stream.of(certificate
                    .map(pc -> "Selected: " + pc.certKind() + ", spec " + Optional.ofNullable(pc.resolvedSpecVersion())
                            .map(Object::toString).orElse("unknown") + ", type "
                            + Optional.ofNullable(pc.getCertType()).map(Object::toString).orElse("unknown"))
                    .orElse("Selected: none (no certificate could be read)"));
            return Stream.of(
                            input,
                            selected,
                            section("Attributes:", attributes.stream().map(FieldDiagnostic::line)),
                            section("Extensions:", extensions.stream().map(FieldDiagnostic::line)),
                            section("Subject alternative name:", subjectAlternativeNames.stream().map(NameDiagnostic::line)),
                            platformTraits.stream().map(summary -> "Platform identifiers: " + summary),
                            specification.stream().flatMap(report -> Stream.concat(
                                    Stream.of("Specification: " + (report.ok() ? "OK" : "FAILED")),
                                    report.issues().stream().map(issue -> "  - " + issue))),
                            section("String bounds (informational):", stringBounds.stream()))
                    .flatMap(lines -> lines)
                    .toList();
        }

        private static Stream<String> section(String heading, Stream<String> entries) {
            List<String> lines = entries.map(line -> "  " + line).toList();
            return lines.isEmpty() ? Stream.empty() : Stream.concat(Stream.of(heading), lines.stream());
        }
    }

    /**
     * Decodes the input and reports what was found, without stopping at the first problem.
     * @param bytes DER or PEM input
     * @return the diagnostic report; never throws for malformed input
     */
    public static DiagnosticReport inspect(byte[] bytes) {
        List<DecodedBlock> blocks = EncodedObjectReader.read(bytes);
        Optional<PlatformCertificate> certificate = fromBlocksSafe(blocks);
        return new DiagnosticReport(
                blocks,
                certificate,
                certificate.map(CertificateDiagnostics::attributes).orElse(List.of()),
                certificate.map(CertificateDiagnostics::extensions).orElse(List.of()),
                certificate.map(CertificateDiagnostics::subjectAlternativeNames).orElse(List.of()),
                certificate.map(CertificateDiagnostics::platformTraits),
                certificate.map(SpecificationValidator::validate),
                certificate.map(CertificateDiagnostics::stringBounds).orElse(List.of()));
    }

    private static Optional<PlatformCertificate> fromBlocksSafe(List<DecodedBlock> blocks) {
        try {
            return Optional.ofNullable(PlatformCertificate.fromBlocks(blocks));
        } catch (RuntimeException e) {
            return Optional.empty();
        }
    }

    private static List<String> stringBounds(PlatformCertificate certificate) {
        Stream<String> fromAttributes = attributeList(certificate).stream()
                .flatMap(attribute -> outOfBounds(OidNames.describe(attribute.getAttrType()), attribute.getAttrValues()));
        Stream<String> fromNames = Optional.ofNullable(certificate.getExtension(Extension.subjectAlternativeName)).stream()
                .flatMap(extension -> {
                    try {
                        return outOfBounds("subjectAlternativeName", extension.getParsedValue());
                    } catch (RuntimeException e) {
                        return Stream.empty();
                    }
                });
        return Stream.concat(fromAttributes, fromNames).toList();
    }

    private static Stream<String> outOfBounds(String where, ASN1Encodable value) {
        ASN1Primitive primitive = value.toASN1Primitive();
        return switch (primitive) {
            case ASN1Sequence sequence -> Arrays.stream(sequence.toArray()).flatMap(element -> outOfBounds(where, element));
            case ASN1Set set -> Arrays.stream(set.toArray()).flatMap(element -> outOfBounds(where, element));
            case ASN1TaggedObject tagged -> outOfBounds(where, tagged.getBaseObject());
            case ASN1String string -> {
                int max = primitive instanceof DERIA5String ? Definitions.URIMAX : Definitions.STRMAX;
                yield Definitions.testStringLength(string, max) ? Stream.empty()
                        : Stream.of(where + ": a string of " + string.getString().length() + " characters is outside 1.." + max);
            }
            default -> Stream.empty();
        };
    }

    private static List<FieldDiagnostic> attributes(PlatformCertificate certificate) {
        return attributeList(certificate).stream()
                .map(attribute -> Optional.ofNullable(ATTRIBUTE_DECODERS.get(attribute.getAttrType()))
                        .map(decoder -> decode(attribute.getAttrType(), false, () -> firstValue(attribute), decoder))
                        .orElseGet(() -> new FieldDiagnostic(attribute.getAttrType(), false, Status.NOT_INTERPRETED, null)))
                .toList();
    }

    private static List<Attribute> attributeList(PlatformCertificate certificate) {
        if (certificate.isAttributeCertificate()) {
            return Arrays.asList(certificate.getAttributeCertificate().getAttributes());
        }
        try {
            return Optional.ofNullable(certificate.getExtension(Extension.subjectDirectoryAttributes))
                    .map(Extension::getParsedValue)
                    .map(SubjectDirectoryAttributes::getInstance)
                    .map(attributes -> ((Vector<?>) attributes.getAttributes()).stream()
                            .filter(Attribute.class::isInstance)
                            .map(Attribute.class::cast)
                            .toList())
                    .orElse(List.of());
        } catch (RuntimeException e) {
            // Reported with the subjectDirectoryAttributes extension.
            return List.of();
        }
    }

    private static Object firstValue(Attribute attribute) {
        return Optional.ofNullable(attribute.getAttrValues())
                .filter(values -> values.size() > 0)
                .map(values -> (Object) values.getObjectAt(0))
                .orElse(null);
    }

    private static List<FieldDiagnostic> extensions(PlatformCertificate certificate) {
        return Optional.ofNullable(certificate.extractExtensions())
                .map(extensions -> Arrays.stream(extensions.getExtensionOIDs())
                        .map(oid -> extension(extensions, oid))
                        .toList())
                .orElse(List.of());
    }

    private static FieldDiagnostic extension(Extensions extensions, ASN1ObjectIdentifier oid) {
        Extension extension = extensions.getExtension(oid);
        return Optional.ofNullable(EXTENSION_DECODERS.get(oid))
                .map(decoder -> decode(oid, extension.isCritical(), extension::getParsedValue, decoder))
                .orElseGet(() -> new FieldDiagnostic(oid, extension.isCritical(), Status.NOT_INTERPRETED, null));
    }

    /**
     * @param value reads the value; reading may itself fail, for example when an extension's DER is malformed
     */
    private static FieldDiagnostic decode(ASN1ObjectIdentifier oid, boolean critical, Supplier<Object> value,
                                          Function<Object, String> decoder) {
        try {
            return Optional.ofNullable(value.get())
                    .map(decoder)
                    .map(summary -> new FieldDiagnostic(oid, critical, Status.DECODED, summary))
                    .orElseGet(() -> new FieldDiagnostic(oid, critical, Status.FAILED, "no value"));
        } catch (RuntimeException e) {
            return new FieldDiagnostic(oid, critical, Status.FAILED, errorText(e));
        }
    }

    private static List<NameDiagnostic> subjectAlternativeNames(PlatformCertificate certificate) {
        Optional<Extension> extension = Optional.ofNullable(certificate.getExtension(Extension.subjectAlternativeName));
        if (extension.isEmpty()) {
            return List.of();
        }
        try {
            return Arrays.stream(GeneralNames.getInstance(extension.get().getParsedValue()).getNames())
                    .flatMap(CertificateDiagnostics::generalName)
                    .toList();
        } catch (RuntimeException e) {
            return List.of(new NameDiagnostic("subjectAlternativeName", null, null, Status.FAILED,
                    "is not a GeneralNames sequence: " + errorText(e)));
        }
    }

    private static Stream<NameDiagnostic> generalName(GeneralName name) {
        return switch (name.getTagNo()) {
            case GeneralName.directoryName -> directoryName(name);
            case GeneralName.otherName -> Stream.of(otherName(name));
            default -> Stream.of(new NameDiagnostic(formName(name.getTagNo()), null,
                    ASN1Utils.toDisplayString(name.getName()), Status.NOT_INTERPRETED, null));
        };
    }

    private static Stream<NameDiagnostic> directoryName(GeneralName name) {
        try {
            return Arrays.stream(X500Name.getInstance(name.getName()).getRDNs())
                    .flatMap(rdn -> Arrays.stream(rdn.getTypesAndValues()))
                    .map(CertificateDiagnostics::directoryAttribute);
        } catch (RuntimeException e) {
            return Stream.of(new NameDiagnostic("directoryName", null, null, Status.FAILED, errorText(e)));
        }
    }

    private static NameDiagnostic directoryAttribute(AttributeTypeAndValue atv) {
        return SubjectAlternativeNameHelper.platformField(atv)
                .map(field -> new NameDiagnostic("directoryName", atv.getType(), ASN1Utils.toDisplayString(atv.getValue()),
                        Status.DECODED, "platform field " + field.getJsonValue()))
                .orElseGet(() -> new NameDiagnostic("directoryName", atv.getType(), ASN1Utils.toDisplayString(atv.getValue()),
                        Status.NOT_INTERPRETED, "not a platform field"));
    }

    private static NameDiagnostic otherName(GeneralName name) {
        try {
            ASN1Sequence otherName = ASN1Sequence.getInstance(name.getName());
            ASN1ObjectIdentifier type = ASN1ObjectIdentifier.getInstance(otherName.getObjectAt(0));
            if (!TCGObjectIdentifier.tcgAtPlatformIdentifier.equals(type)) {
                return new NameDiagnostic("otherName", type, null, Status.NOT_INTERPRETED, null);
            }
            TraitMap traits = TraitMap.getInstance(ASN1TaggedObject.getInstance(otherName.getObjectAt(1)).getBaseObject());
            return new NameDiagnostic("otherName", type, null, Status.DECODED, traitCount(traits));
        } catch (RuntimeException e) {
            return new NameDiagnostic("otherName", null, null, Status.FAILED, errorText(e));
        }
    }

    private static String platformTraits(PlatformCertificate certificate) {
        try {
            return Optional.ofNullable(SubjectAlternativeNameHelper.extractPlatformTraits(
                            certificate.subjectAlternativeNames(), certificate.resolvedSpecVersion()))
                    .map(traits -> TraitCollection.from(traits).stream()
                            .map(trait -> OidNames.name(trait.getTraitCategory()).orElse(String.valueOf(trait.getTraitCategory()))
                                    + "=" + ASN1Utils.toDisplayString(trait.getTraitValue()))
                            .collect(Collectors.joining(", ")))
                    .orElse("none found");
        } catch (RuntimeException e) {
            return "FAILED " + errorText(e);
        }
    }

    private static String formName(int tag) {
        return switch (tag) {
            case GeneralName.rfc822Name -> "rfc822Name";
            case GeneralName.dNSName -> "dNSName";
            case GeneralName.x400Address -> "x400Address";
            case GeneralName.ediPartyName -> "ediPartyName";
            case GeneralName.uniformResourceIdentifier -> "uniformResourceIdentifier";
            case GeneralName.iPAddress -> "ipAddress";
            case GeneralName.registeredID -> "registeredID";
            default -> "GeneralName[" + tag + "]";
        };
    }

    private static String traitCount(Object value) {
        return TraitCollection.from(TraitMap.getInstance(value)).stream().count() + " trait(s)";
    }

    private static String componentCount(List<?> components) {
        return Optional.ofNullable(components).map(List::size).orElse(0) + " component(s)";
    }

    private static String decoded(Object value) {
        return Optional.ofNullable(value)
                                .map(_ -> "")
                                .orElseThrow(() -> new IllegalArgumentException("value decoded to nothing"));
    }

    private static String errorText(RuntimeException e) {
        return Optional.ofNullable(e.getMessage())
                            .orElse(e.getClass().getSimpleName());
    }

    private static String statusText(Status status) {
        return switch (status) {
            case DECODED -> "decoded";
            case FAILED -> "FAILED";
            case NOT_INTERPRETED -> "not interpreted";
        };
    }
}

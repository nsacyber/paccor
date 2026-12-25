package paccor.cli;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.Callable;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import paccor.cert.CertKind;
import paccor.cert.PlatformCertificate;
import paccor.cli.pv.ReadableFileConverter;
import paccor.crypto.AlgorithmSupport;
import paccor.diagnostics.CertificateDiagnostics;
import paccor.model.PlatformCertificateInformationModel;
import paccor.normalization.PlatformConfigurationNormalizer;
import paccor.normalization.decode.ComponentDecoder;
import paccor.normalization.decode.DecodedComponent;
import paccor.normalization.decode.DecodedField;
import paccor.normalization.decode.FieldPart;
import paccor.normalization.registry.ComponentClassRegistry;
import paccor.tcg.credential.PlatformConfigurationV3;
import paccor.tcg.credential.TBBSecurityAssertions;
import paccor.tcg.credential.TCGPlatformSpecification;
import paccor.tcg.credential.TCGObjectIdentifier;
import paccor.tcg.credential.TraitCollection;
import paccor.tcg.credential.TraitMap;
import paccor.tcg.credential.URIReference;
import picocli.CommandLine.Command;
import picocli.CommandLine.Mixin;
import picocli.CommandLine.Option;

/**
 * The {@code view} command: shows a platform certificate's contents, or with {@code --diagnose}, how each field
 * decodes.
 */
@Command(name = "view", mixinStandardHelpOptions = true, description = "Display a summary of a platform certificate")
public class ViewCmd implements Callable<Integer>, HasCommonOptions {

    /**
     * Creates the command; picocli sets its options from the command line.
     */
    public ViewCmd() {
    }

    @Mixin private CommonOptions common;

    @Option(
            names = {CliOptionNames.PLATFORM_CERT_FILE_SHORT, CliOptionNames.X509V2_ATTR_CERT_LONG,
                    CliOptionNames.PKC_PLATFORM_CERT_LONG, CliOptionNames.CERTIFICATE_LONG },
            description = "Platform certificate file",
            required = true,
            converter = ReadableFileConverter.class)
    private File platformCertFile;

    @Option(
            names = CliOptionNames.DIAGNOSE_LONG,
            description = "Also list the input's PEM blocks, every attribute and extension with whether it decoded, "
                    + "the subject alternative name entries, and the specification check. Printed even when the "
                    + "certificate cannot be read.")
    private boolean diagnose;

    @Option(
            names = CliOptionNames.LIST_COMPONENTS_LONG,
            description = "List each platform component, interpreted as its component class "
                    + "registry specifies, with names from pci.ids, the IEEE company IDs, the private enterprise "
                    + "numbers and the component class tables.")
    private boolean listComponents;

    @Override
    public CommonOptions commonOptions() {
        return common;
    }

    @Override
    public Integer call() {
        Optional<CertificateDiagnostics.DiagnosticReport> diagnostics = diagnose
                ? Optional.of(CertificateDiagnostics.inspect(readBytes()))
                : Optional.empty();
        PlatformCertificate certificate = PlatformCertificate.load(platformCertFile);
        if (certificate == null) {
            common.printError("Could not read platform certificate provided.");
            diagnostics.ifPresent(this::printDiagnostics);
            return ClientExitCodes.USAGE_ERROR.code();
        }
        int result = summarize(certificate);
        diagnostics.ifPresent(this::printDiagnostics);
        return result;
    }

    private byte[] readBytes() {
        try {
            return Files.readAllBytes(platformCertFile.toPath());
        } catch (IOException e) {
            return new byte[0];
        }
    }

    private void printDiagnostics(CertificateDiagnostics.DiagnosticReport report) {
        println("Diagnostics:");
        report.lines().forEach(line -> println("  " + line));
    }

    private int summarize(PlatformCertificate certificate) {

        PlatformCertificateInformationModel info = PlatformCertificateInformationModel.from(certificate);

        if (info == null) {
            println("Could not read platform certificate information.");
            return ClientExitCodes.USAGE_ERROR.code();
        }

        println("Certificate File: " + platformCertFile.getPath());
        println("Certificate Kind: " + certificate.certKind());
        println("Certificate Type: " + valueOrUnknown(certificate.getCertType()));
        println("Certificate Spec Version: " + valueOrUnknown(certificate.resolvedSpecVersion()));
        println("Declared TCG Credential Spec: " + info.describeCredSpec());
        println("Validity:");
        println("  Not Before: " + valueOrUnknown(certificate.extractNotBefore()));
        println("  Not After: " + valueOrUnknown(certificate.extractNotAfter()));
        println("Signature Algorithm: " + valueOrUnknown(AlgorithmSupport.printSignatureNameOrOid(certificate.extractSignatureAlgorithm())));
        println((certificate.certKind() == CertKind.AC ? "Holder: " : "Subject: ") + info.describeSubject());
        println("Issuer: " + info.describeIssuer());
        println("Serial: " + info.getCertSerialNumber());

        TCGPlatformSpecification platformSpec = info.getTcgPlatformSpecification();
        if (platformSpec != null) {
            println("TCG Platform Spec: " + platformSpec.getVersion().describe());
        }

        TBBSecurityAssertions assertions = info.getTbbSecurityAssertions();
        if (assertions != null) {
            println("TBB Security Assertions: present");
        }

        URIReference configUri = certificate.platformConfigUri();
        if (configUri != null) {
            println("Platform Config URI: " + configUri.getUniformResourceIdentifier().getString());
        } else if (info.getPlatformConfigUri() != null) {
            println("Platform Config URI: " + info.getPlatformConfigUri());
        }

        PlatformConfigurationV3 configuration = info.getPlatformConfiguration();
        List<TraitMap> components = PlatformConfigurationNormalizer.componentsForValidation(configuration);
        println("Platform Components: " + components.size());
        if (listComponents) {
            ComponentDecoder decoder = ComponentDecoder.shared();
            for (int i = 0; i < components.size(); i++) {
                printComponent(i + 1, decoder.decode(components.get(i)));
            }
        }
        TraitMap platformFacts = info.getPlatformTraits();
        if (platformFacts != null && !platformFacts.isEmpty()) {
            println("Platform Facts: " + summarizePlatformTraits(platformFacts));
        } else if (!components.isEmpty()) {
            println("Platform Facts: unavailable");
        }

        TraitMap previous = info.getPreviousPlatformCertificates();
        println("Previous Platform Certificates: " + countTraits(previous));

        TraitMap anchors = info.getCryptographicAnchors();
        println("Cryptographic Anchors: " + countTraits(anchors));

        TraitMap ownership = info.getPlatformOwnership();
        println("Platform Ownership: " + countTraits(ownership));

        TraitMap manufacturingAssertions = info.getManufacturingAssertions();
        println("Manufacturing Assertions: " + countTraits(manufacturingAssertions));

        return ClientExitCodes.SUCCESS.code();
    }

    private void printComponent(int number, DecodedComponent component) {
        String kind = component.registry()
                .map(ComponentClassRegistry::shortName)
                .orElseGet(() -> Optional.ofNullable(component.registryOid()).map(Object::toString).orElse("No class"));
        String classNames = component.classNames().isEmpty() ? "" : " " + String.join(" > ", component.classNames());
        String classValue = component.classValue() == null ? "" : " (" + component.classValue() + ")";
        println("  [" + number + "] " + kind + ":" + classNames + classValue);
        component.classParts().forEach(part -> println("      " + part.label() + ": " + describe(part)));
        for (DecodedField field : component.fields()) {
            Stream<String> primary = field.primaryPart().map(ViewCmd::describe).stream();
            Stream<String> others = field.otherParts().stream().map(part -> part.label() + ": " + describe(part));
            String text = Stream.concat(primary, others).collect(Collectors.joining(" | "));
            println("      " + field.label() + ": " + text);
        }
    }

    private static String describe(FieldPart part) {
        String value = part.value().trim();
        return part.name().filter(name -> !name.equals(value)).map(name -> name + " (" + value + ")").orElse(value);
    }

    private void println(String text) {
        common.printInfo(text);
    }

    private static String valueOrUnknown(Object value) {
        return value != null ? value.toString() : "unknown";
    }

    private static int countTraits(TraitMap traits) {
        return traits == null ? 0 : traits.size();
    }

    private static String summarizePlatformTraits(TraitMap traits) {
        TraitCollection collection = TraitCollection.from(traits);
        return "manufacturer=" + collection.firstStringWithCategory(TCGObjectIdentifier.tcgTrCatPlatformManufacturer).orElse("?")
                + ", model=" + collection.firstStringWithCategory(TCGObjectIdentifier.tcgTrCatPlatformModel).orElse("?")
                + ", version=" + collection.firstStringWithCategory(TCGObjectIdentifier.tcgTrCatPlatformVersion).orElse("?")
                + ", serial=" + collection.firstStringWithCategory(TCGObjectIdentifier.tcgTrCatPlatformSerial).orElse("?")
                + ", manufacturerId=" + collection.firstStringWithCategory(TCGObjectIdentifier.tcgTrCatPlatformManufactureridentifier).orElse("?");
    }
}

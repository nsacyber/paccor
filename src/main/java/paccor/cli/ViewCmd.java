package paccor.cli;

import paccor.cert.CertKind;
import paccor.cert.PlatformCertificate;
import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.Callable;
import paccor.diagnostics.CertificateDiagnostics;
import paccor.cli.pv.ReadableFileConverter;
import paccor.crypto.AlgorithmSupport;
import paccor.model.PlatformCertificateInformationModel;
import paccor.normalization.PlatformConfigurationNormalizer;
import picocli.CommandLine.Command;
import picocli.CommandLine.Mixin;
import picocli.CommandLine.Option;
import paccor.tcg.credential.PlatformConfigurationV3;
import paccor.tcg.credential.TBBSecurityAssertions;
import paccor.tcg.credential.TCGPlatformSpecification;
import paccor.tcg.credential.TCGObjectIdentifier;
import paccor.tcg.credential.TraitCollection;
import paccor.tcg.credential.TraitMap;
import paccor.tcg.credential.URIReference;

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

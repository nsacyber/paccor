package paccor.cli;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.Callable;
import java.util.stream.Stream;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import paccor.cert.CertKind;
import paccor.cert.CertSigEncoding;
import paccor.cert.CertSpecVersion;
import paccor.cert.TbsEnvelope;
import paccor.cli.pv.CertSigEncodingConverter;
import paccor.cli.pv.ReadableFileConverter;
import paccor.exception.PaccorException;
import paccor.crypto.LocalSignatureStrategy;
import paccor.crypto.Pkcs11SignatureStrategy;
import paccor.crypto.ProvidedSignatureStrategy;
import paccor.crypto.RemoteSignatureStrategy;
import paccor.crypto.SignatureService;
import paccor.crypto.SignatureStrategy;
import paccor.crypto.AlgorithmPolicy;
import paccor.crypto.AlgorithmPreferences;
import picocli.CommandLine.Command;
import picocli.CommandLine.Mixin;
import picocli.CommandLine.Option;

/**
 * Command to assemble a Platform Certificate from a TBS envelope and a signature. The signature can be provided or
 * generated using a variety of signing modes.
 */
@Command(name = "assemble", mixinStandardHelpOptions = true, description = "Assemble the Platform Certificate")
public class AssembleCmd implements Callable<Integer>, HasCommonOptions {

    /**
     * Creates the command; picocli sets its options from the command line.
     */
    public AssembleCmd() {
    }

    @Mixin
    private CommonOptions common;
    @Mixin
    private AlgorithmOptions algorithmOptions;
    @Option(names = { CliOptionNames.IN_SHORT, CliOptionNames.IN_LONG, CliOptionNames.TBS_LONG }, required = true, description = "Input to-be-signed data from JSON", converter = ReadableFileConverter.class)
    private File inJson;
    @Option(names = { CliOptionNames.FILE_OUT_SHORT, CliOptionNames.FILE_OUT_LONG }, required = true)
    private File outFile;
    @Option(names = CliOptionNames.PEM_LONG, description = "PEM output")
    private boolean pem;
    @Option(names = CliOptionNames.SIG_ENCODING_LONG, defaultValue = "der", description = "${COMPLETION-CANDIDATES} (default: ${DEFAULT-VALUE})", converter={CertSigEncodingConverter.class})
    private CertSigEncoding sigEncoding = CertSigEncoding.DER;
    @Option(names = { CliOptionNames.ISSUER_CERT_SHORT, CliOptionNames.ISSUER_CERT_LONG }, description = "Certificate containing the public key that signs the input. Required for all signing modes (detached, local, pkcs11, remote).", converter = ReadableFileConverter.class)
    private File issuerCert;
    // Provided signature options
    @Option(names = CliOptionNames.SIGNATURE_LONG, description = "Detached signature (Base64)")
    private String signatureB64;
    // Local options
    @Option(names = { CliOptionNames.LOCAL_KEY_SHORT, CliOptionNames.LOCAL_KEY_LONG }, description = "Sign locally with a private key file (PKCS#8, PKCS#1, or PKCS#12)", converter = ReadableFileConverter.class)
    private File localKey;
    @Option(names = CliOptionNames.LOCAL_KEY_PASSWORD_LONG, description = "Password for a PKCS#12 local key. Other local users can see it in the process list; prefer --local-key-password-file.")
    private String localKeyPassword;
    @Option(names = CliOptionNames.LOCAL_KEY_PASSWORD_FILE_LONG, description = "File containing the password for a PKCS#12 local key", converter = ReadableFileConverter.class)
    private File localKeyPasswordFile;
    // PKCS#11 options
    @Option(names = CliOptionNames.PKCS11_MODULE_LONG, description = "Path to PKCS#11 module (.so/.dll)")
    private File pkcs11Module;
    @Option(names = CliOptionNames.PKCS11_SLOT_LONG, description = "PKCS#11 slot list index (0 = first token)")
    private Integer pkcs11Slot;
    @Option(names = CliOptionNames.PKCS11_TOKEN_LABEL_LONG, description = "PKCS#11 token label")
    private String pkcs11TokenLabel;
    @Option(names = CliOptionNames.PKCS11_KEY_ALIAS_LONG, description = "Alias/label of private key on token")
    private String pkcs11KeyAlias;
    @Option(names = CliOptionNames.PKCS11_KEY_ID_LONG, description = "Hex ID of private key on token")
    private String pkcs11KeyIdHex;
    @Option(names = CliOptionNames.PKCS11_PIN_LONG, description = "PIN for the PKCS#11 token. Other local users can see it in the process list; prefer --pkcs11-pin-file or the PKCS11_PIN environment variable.")
    private String pkcs11Pin;
    @Option(names = CliOptionNames.PKCS11_PIN_FILE_LONG, description = "File containing PIN for the PKCS#11 token")
    private File pkcs11PinFile;
    // Remote signer options
    @Option(names = CliOptionNames.REMOTE_URL_LONG, description = "Remote signer URL")
    private String remoteUrl;
    @Option(names = CliOptionNames.REMOTE_AUTH_LONG, description = "Remote signer auth descriptor, e.g., bearer:<token> or header:Name=Value")
    private String remoteAuth;
    @Option(names = CliOptionNames.REMOTE_TIMEOUT_LONG, description = "Remote signer timeout ms", defaultValue = "15000")
    private int remoteTimeoutMs;

    @Override
    public CommonOptions commonOptions() {
        return common;
    }

    @Override
    public Integer call() throws Exception {
        TbsEnvelope env = TbsEnvelope.read(inJson);
        if (env.getKind() == null) {
            common.printError("The envelope does not give its kind (AC or PKC). Add it with paccor certgen.");
            return ClientExitCodes.VALIDATION_FAILED.code();
        }
        byte[] tbs = env.decode();
        AlgorithmIdentifier algId = env.decodeAlgId();

        // Validate certificate specification version if present
        Integer certSpecErr = validateCertSpecVersion(env);
        if (certSpecErr > 0) {
            return certSpecErr;
        }

        String optErr = validateSignatureOptions();
        if (optErr != null) {
            common.printError(optErr);
            return ClientExitCodes.USAGE_ERROR.code();
        }

        SignatureStrategy strategy = decodeSignatureStrategy();
        if (strategy == null) {
            writeStub(env);
            common.printInfo("No signing mode selected; wrote assembled stub to " + outFile.getAbsolutePath());
            return ClientExitCodes.SUCCESS.code();
        }

        String envErr = validateEnvelopeForSigning(env, tbs, algId);
        if (envErr != null) {
            common.printError(envErr);
            return ClientExitCodes.VALIDATION_FAILED.code();
        }

        AlgorithmPreferences algorithms;
        try {
            algorithms = algorithmOptions.preferences(AlgorithmPolicy.ENFORCED);
        } catch (IllegalArgumentException e) {
            common.printError(e.getMessage());
            return ClientExitCodes.USAGE_ERROR.code();
        }
        env.decodeSerialNumber(tbs)
                .filter(serial -> serial.signum() <= 0)
                .ifPresent(serial -> common.printWarning("The TBS has serial number " + serial
                        + "; RFC 5280 requires a positive one. Fix it with paccor certgen."));
        Optional<String> algorithmFinding = algorithms.check(algId, "The envelope's signature algorithm");
        if (algorithmFinding.isPresent()) {
            if (!algorithms.accepts(algId)) {
                common.printError(algorithmFinding.get());
                return ClientExitCodes.VALIDATION_FAILED.code();
            }
            common.printWarning(algorithmFinding.get());
        }

        byte[] sig = strategy.sign(tbs, algId);
        boolean local = strategy.isLocal();

        // sig was created if the program gets to this point.
        if (isSignatureInvalid(tbs, algId, sig, this.issuerCert)) {
            common.printError("Signature verification failed");
            return ClientExitCodes.VALIDATION_FAILED.code();
        }

        byte[] outDer = CliHelper.assembleDer(tbs, algId, sig);
        byte[] out = maybeToPem(outDer, env.getKind());
        writeBytes(outFile, out);
        common.printInfo("Wrote assembled credential" + (local ? " (locally signed)" : "") + " to " + outFile.getAbsolutePath());
        return ClientExitCodes.SUCCESS.code();
    }

    private SignatureStrategy decodeSignatureStrategy() {
        SignatureStrategy strategy = null;
        if (signatureB64 != null) {
            strategy = new ProvidedSignatureStrategy(signatureB64, sigEncoding);
        } else if (localKey != null) {
            strategy = new LocalSignatureStrategy(localKey, localKeyPassword, localKeyPasswordFile);
        } else if (pkcs11Module != null) {
            strategy = new Pkcs11SignatureStrategy(pkcs11Module, pkcs11Slot, pkcs11TokenLabel, pkcs11KeyAlias, pkcs11KeyIdHex, pkcs11Pin, pkcs11PinFile);
        } else if (remoteUrl != null) {
            strategy = new RemoteSignatureStrategy(remoteUrl, remoteAuth, remoteTimeoutMs);
        }
        return strategy;
    }

    /**
     *
     * @param env TbsEnvelope object
     * @return Integer to match PicoCli call() method return type.
     */
    private Integer validateCertSpecVersion(TbsEnvelope env) {
        if (env.getCertSpecVersion() == null) {
            // Default to V2_0
            env.setCertSpecVersion(CertSpecVersion.V2_0);
            return 0;
        }

        CertSpecVersion certSpec = env.getCertSpecVersion();
        CertKind type = env.getKind();

        // Validate that the output type is supported by the cert spec version
        if (!certSpec.supportsOutputType(type)) {
            common.printError("Certificate specification " + certSpec + " does not support output type " + type);
            common.printError(certSpec.getDescription());
            return ClientExitCodes.VALIDATION_FAILED.code();
        }

        return 0;
    }

    /**
     * Validates the signature options provided.
     *
     * @return A {@code String} containing an error message if validation fails, or {@code null}
     *         if all signature options are valid.
     */
    private String validateSignatureOptions() {
        int modes = (int)Stream.of(
                                signatureB64,
                                localKey,
                                pkcs11Module,
                                remoteUrl)
                        .filter(Objects::nonNull)
                        .count();
        if (modes == 0) {
            return null; // stub path when neither tbs nor algId provided
        }
        if (modes != 1) {
            return "Choose exactly one signing mode: --signature, --local-key, --pkcs11-module, or --remote-url.";
        }
        if (localKey == null && (localKeyPassword != null || localKeyPasswordFile != null)) {
            return "--local-key-password and --local-key-password-file require --local-key.";
        }
        if (localKeyPassword != null && localKeyPasswordFile != null) {
            return "Choose at most one of --local-key-password or --local-key-password-file.";
        }
        if (issuerCert == null) {
            return "--issuer-cert is required for the selected signing mode.";
        }
        if (pkcs11Module != null) {
            return validatePkcs11SignatureOptions();
        }
        return null;
    }

    /**
     * Validates the signature options provided.
     *
     * @return A {@code String} containing an error message if validation fails, or {@code null}
     *         if all signature options are valid.
     */
    private String validatePkcs11SignatureOptions() {
        if (pkcs11Pin == null && pkcs11PinFile == null && System.getenv("PKCS11_PIN") == null) {
            return "PKCS#11 PIN must be provided via --pkcs11-pin, --pkcs11-pin-file, or PKCS11_PIN env.";
        }
        if (pkcs11KeyAlias == null && pkcs11KeyIdHex == null) {
            return "Provide --pkcs11-key-alias or --pkcs11-key-id.";
        }
        return null;
    }

    /**
     * Verifies the validity of a digital signature using the specified issuer certificate and algorithm identifier.
     *
     * @param tbs the data that was signed.
     * @param algId the algorithm identifier specifying the signature algorithm.
     * @param sig the provided digital signature to validate.
     * @param issuerCert the certificate of the issuer used for verifying the signature.
     * @return true if the signature is valid, false otherwise.
     */
    public static boolean isSignatureValid(byte[] tbs, AlgorithmIdentifier algId, byte[] sig, File issuerCert) {
        return SignatureService.verifyWithCert(issuerCert, algId, tbs, sig);
    }

    /**
     * Determines whether a digital signature is invalid using the specified issuer certificate and algorithm identifier.
     *
     * @param tbs the data that was signed.
     * @param algId the algorithm identifier specifying the signature algorithm.
     * @param sig the provided digital signature to verify.
     * @param issuerCert the certificate of the issuer used for verifying the signature.
     * @return true if the signature is invalid, false otherwise.
     */
    public static boolean isSignatureInvalid(byte[] tbs, AlgorithmIdentifier algId, byte[] sig, File issuerCert) {
        return !isSignatureValid(tbs, algId, sig, issuerCert);
    }

    private static String validateEnvelopeForSigning(TbsEnvelope env, byte[] tbs, AlgorithmIdentifier algId) {
        if (tbs.length == 0) {
            return "The envelope has no TBS data (tbsDerB64); nothing to sign.";
        }
        if (algId == null) {
            return "The envelope has no signature algorithm (sigAlgDerB64).";
        }
        if (!env.tbsDigestMatches(tbs)) {
            return "The envelope's sha256OfTbs does not match its TBS data.";
        }
        Optional<AlgorithmIdentifier> inner = env.decodeInnerSignatureAlgId(tbs);
        if (inner.isEmpty()) {
            return "The TBS data does not parse as a " + env.getKind() + " to-be-signed structure.";
        }
        return inner.filter(algId::equals).isPresent() ? null
                : "The signature algorithm inside the TBS (" + inner.get().getAlgorithm().getId()
                        + ") does not match the envelope's sigAlgDerB64 (" + algId.getAlgorithm().getId() + ").";
    }

    private byte[] maybeToPem(byte[] der, CertKind type) {
        return pem ? type.pemType().toPem(der).getBytes(StandardCharsets.US_ASCII) : der;
    }
    private void writeBytes(File f, byte[] data) throws PaccorException {
        try {
            Files.write(f.toPath(), data);
        } catch (IOException e) {
            throw new PaccorException(ClientExitCodes.RUNTIME_ERROR, "An error was encountered while attempting to write to file (" + outFile.getAbsolutePath() + ")", e);
        }
    }
    private void writeStub(TbsEnvelope env) throws PaccorException {
        try {
            Files.write(outFile.toPath(), (env.getKind().name() + "\n").getBytes());
        } catch (IOException e) {
            throw new PaccorException(ClientExitCodes.RUNTIME_ERROR, "An error was encountered while attempting to write to file (" + outFile.getAbsolutePath() + ")", e);
        }
    }
}

package paccor.cli;

import paccor.cert.CertKind;
import paccor.cert.TbsEnvelope;
import java.io.File;
import java.math.BigInteger;
import java.nio.file.Files;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;
import paccor.crypto.HashAlgorithm;
import paccor.crypto.SignatureService;
import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.util.encoders.Hex;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.ObjectMapper;

public class AssembleCmdTest extends TestSupport {

    private static String b64(byte[] der) {
        return Base64.getEncoder().encodeToString(der);
    }

    @Test
    public void testAssembleWithDetachedSignature_success() throws Exception {
        // Build minimal ASN.1 TBS (a simple sequence) that can be parsed
        AlgorithmIdentifier algId = new AlgorithmIdentifier(PKCSObjectIdentifiers.sha256WithRSAEncryption, DERNull.INSTANCE);
        byte[] tbs = AlgorithmCmdTbsTestData.pkcTbs(algId);
        File key = new File("src/test/resources/TestCA.private.example.pem");
        File cert = new File("src/test/resources/TestCA.cert.example.pem");
        byte[] sig = SignatureService.sign(tbs, algId, key);

        TbsEnvelope env = TbsEnvelope.builder()
                .kind(CertKind.PKC)
                .tbsDerB64(b64(tbs))
                .sigAlgDerB64(b64(algId.getEncoded()))
                .build();
        File envJson = tempFile("tbs-", ".json");
        new ObjectMapper().writerWithDefaultPrettyPrinter().writeValue(envJson, env);
        File out = tempFile("assembled-", ".der");

        int code = RootCmd.commandLine().execute(
                "assemble",
                "--in", envJson.getAbsolutePath(),
                "--out", out.getAbsolutePath(),
                "--signature", Base64.getEncoder().encodeToString(sig),
                "--issuer-cert", cert.getAbsolutePath()
        );
        Assertions.assertEquals(0, code);
        Assertions.assertTrue(out.length() > 0);
    }

    @Test
    public void testAssembleWithDetachedSignature_failOnBadSig() throws Exception {
        AlgorithmIdentifier algId = new AlgorithmIdentifier(PKCSObjectIdentifiers.sha256WithRSAEncryption, DERNull.INSTANCE);
        byte[] tbs = AlgorithmCmdTbsTestData.pkcTbs(algId);
        File cert = new File("src/test/resources/TestCA.cert.example.pem");

        TbsEnvelope env = TbsEnvelope.builder()
                .kind(CertKind.PKC)
                .tbsDerB64(b64(tbs))
                .sigAlgDerB64(b64(algId.getEncoded()))
                .build();
        File envJson = tempFile("tbs-", ".json");
        new ObjectMapper().writerWithDefaultPrettyPrinter().writeValue(envJson, env);
        File out = tempFile("assembled-", ".der");

        // Corrupted signature (random bytes base64)
        String badSigB64 = Base64.getEncoder().encodeToString(new byte[]{1,2,3,4,5});
        int code = RootCmd.commandLine().execute(
                "assemble",
                "--in", envJson.getAbsolutePath(),
                "--out", out.getAbsolutePath(),
                "--signature", badSigB64,
                "--issuer-cert", cert.getAbsolutePath()
        );
        Assertions.assertEquals(ClientExitCodes.VALIDATION_FAILED.code(), code);
    }

    @Test
    public void testAssembleLocalKey_strictVerify() throws Exception {
        AlgorithmIdentifier algId = new AlgorithmIdentifier(PKCSObjectIdentifiers.sha256WithRSAEncryption, DERNull.INSTANCE);
        byte[] tbs = AlgorithmCmdTbsTestData.pkcTbs(algId);
        TbsEnvelope env = TbsEnvelope.builder()
                .kind(CertKind.PKC)
                .tbsDerB64(b64(tbs))
                .sigAlgDerB64(b64(algId.getEncoded()))
                .build();
        File envJson = tempFile("tbs-", ".json");
        new ObjectMapper().writerWithDefaultPrettyPrinter().writeValue(envJson, env);
        File out = tempFile("assembled-", ".der");

        File key = new File("src/test/resources/ca_2187.key");
        File cert = new File("src/test/resources/ca_2187.crt");

        int code = RootCmd.commandLine().execute(
                "assemble",
                "--in", envJson.getAbsolutePath(),
                "--out", out.getAbsolutePath(),
                "--local-key", key.getAbsolutePath(),
                "--issuer-cert", cert.getAbsolutePath()
        );
        Assertions.assertEquals(0, code);
    }

    @Test
    public void testAssembleStubFallback_whenMissingInputs() throws Exception {
        // Envelope with only type; missing tbs/algId should trigger stub write
        TbsEnvelope env = TbsEnvelope.builder().kind(CertKind.PKC).build();
        File envJson = tempFile("tbs-", ".json");
        new ObjectMapper().writerWithDefaultPrettyPrinter().writeValue(envJson, env);
        File out = tempFile("assembled-", ".txt");
        int code = RootCmd.commandLine().execute(
                "assemble",
                "--in", envJson.getAbsolutePath(),
                "--out", out.getAbsolutePath()
        );
        Assertions.assertEquals(0, code);
        String content = Files.readString(out.toPath());
        Assertions.assertTrue(content.startsWith("PKC"));
    }

    @Test
    public void testStubWithoutKindIsRejected() throws Exception {
        File envJson = tempFile("tbs-", ".json");
        new ObjectMapper().writerWithDefaultPrettyPrinter().writeValue(envJson, TbsEnvelope.builder().build());
        File out = tempFile("assembled-", ".txt");
        int code = RootCmd.commandLine().execute(
                "assemble",
                "--in", envJson.getAbsolutePath(),
                "--out", out.getAbsolutePath()
        );
        Assertions.assertEquals(ClientExitCodes.VALIDATION_FAILED.code(), code);
        Assertions.assertEquals(0, out.length());
    }

    @Test
    public void testSerialZeroIsSignedWithAWarning() throws Exception {
        AlgorithmIdentifier algId = new AlgorithmIdentifier(PKCSObjectIdentifiers.sha256WithRSAEncryption, DERNull.INSTANCE);
        TbsEnvelope env = TbsEnvelope.builder()
                .kind(CertKind.PKC)
                .tbsDerB64(b64(AlgorithmCmdTbsTestData.pkcTbs(algId, BigInteger.ZERO)))
                .sigAlgDerB64(b64(algId.getEncoded()))
                .build();
        File envJson = tempFile("tbs-", ".json");
        new ObjectMapper().writerWithDefaultPrettyPrinter().writeValue(envJson, env);
        File out = tempFile("assembled-", ".der");
        List<String> warnings = new CopyOnWriteArrayList<>();
        Handler handler = new Handler() {
            @Override
            public void publish(LogRecord logRecord) {
                if (logRecord.getLevel() == Level.WARNING) {
                    warnings.add(logRecord.getMessage());
                }
            }

            @Override
            public void flush() {}

            @Override
            public void close() {}
        };
        Logger logger = Logger.getLogger(CommonOptions.class.getName());
        logger.addHandler(handler);
        int code;
        try {
            code = RootCmd.commandLine().execute(
                    "assemble",
                    "--in", envJson.getAbsolutePath(),
                    "--out", out.getAbsolutePath(),
                    "--local-key", "src/test/resources/ca_2187.key",
                    "--issuer-cert", "src/test/resources/ca_2187.crt"
            );
        } finally {
            logger.removeHandler(handler);
        }
        Assertions.assertEquals(0, code);
        Assertions.assertTrue(warnings.stream().anyMatch(warning -> warning.contains("serial number 0")), warnings.toString());
    }

    @Test
    public void testAssembleLocalKeyMlDsa65() throws Exception {
        AlgorithmIdentifier algId = new AlgorithmIdentifier(NISTObjectIdentifiers.id_ml_dsa_65);
        byte[] tbs = AlgorithmCmdTbsTestData.pkcTbs(algId);
        TbsEnvelope env = TbsEnvelope.builder()
                .kind(CertKind.PKC)
                .tbsDerB64(b64(tbs))
                .sigAlgDerB64(b64(algId.getEncoded()))
                .build();
        File envJson = tempFile("tbs-mldsa-", ".json");
        new ObjectMapper().writerWithDefaultPrettyPrinter().writeValue(envJson, env);
        File out = tempFile("assembled-mldsa-", ".der");

        File key = new File("src/test/resources/TestCA.mldsa65.private.example.pem");
        File cert = new File("src/test/resources/TestCA.mldsa65.cert.example.pem");

        int code = RootCmd.commandLine().execute(
                "assemble",
                "--in", envJson.getAbsolutePath(),
                "--out", out.getAbsolutePath(),
                "--local-key", key.getAbsolutePath(),
                "--issuer-cert", cert.getAbsolutePath()
        );
        Assertions.assertEquals(0, code);
        Assertions.assertTrue(out.length() > 0);
    }

    private int assembleWithLocalKey(TbsEnvelope env, File out) throws Exception {
        File envJson = tempFile("tbs-", ".json");
        new ObjectMapper().writerWithDefaultPrettyPrinter().writeValue(envJson, env);
        return RootCmd.commandLine().execute(
                "assemble",
                "--in", envJson.getAbsolutePath(),
                "--out", out.getAbsolutePath(),
                "--local-key", "src/test/resources/TestCA.private.example.pem",
                "--issuer-cert", "src/test/resources/TestCA.cert.example.pem"
        );
    }

    @Test
    public void testSigningModeWithoutTbsIsAnError() throws Exception {
        File out = tempFile("assembled-", ".der");
        int code = assembleWithLocalKey(TbsEnvelope.builder().kind(CertKind.PKC).build(), out);
        Assertions.assertEquals(ClientExitCodes.VALIDATION_FAILED.code(), code);
        Assertions.assertEquals(0, out.length(), "no stub may be written when a signing mode was selected");
    }

    @Test
    public void testSha256OfTbsMismatchIsRejected() throws Exception {
        AlgorithmIdentifier algId = new AlgorithmIdentifier(PKCSObjectIdentifiers.sha256WithRSAEncryption, DERNull.INSTANCE);
        byte[] tbs = AlgorithmCmdTbsTestData.pkcTbs(algId);
        TbsEnvelope env = TbsEnvelope.builder()
                .kind(CertKind.PKC)
                .tbsDerB64(b64(tbs))
                .sigAlgDerB64(b64(algId.getEncoded()))
                .sha256OfTbs("00".repeat(32))
                .build();
        Assertions.assertEquals(ClientExitCodes.VALIDATION_FAILED.code(), assembleWithLocalKey(env, tempFile("assembled-", ".der")));

        env.setSha256OfTbs(Hex.toHexString(HashAlgorithm.SHA256.digest(tbs)));
        Assertions.assertEquals(ClientExitCodes.SUCCESS.code(), assembleWithLocalKey(env, tempFile("assembled-", ".der")));
    }

    @Test
    public void testEnvelopeWithoutKindIsRejected() throws Exception {
        // An envelope that does not say whether it holds an AC or a PKC, with an empty SEQUENCE as the TBS.
        AlgorithmIdentifier algId = new AlgorithmIdentifier(PKCSObjectIdentifiers.sha256WithRSAEncryption, DERNull.INSTANCE);
        TbsEnvelope env = TbsEnvelope.builder()
                .tbsDerB64("MAA=")
                .sigAlgDerB64(b64(algId.getEncoded()))
                .build();
        File out = tempFile("assembled-", ".der");
        Assertions.assertEquals(ClientExitCodes.VALIDATION_FAILED.code(), assembleWithLocalKey(env, out));
        Assertions.assertEquals(0, out.length());
    }

    @Test
    public void testInnerAlgorithmMismatchIsRejected() throws Exception {
        AlgorithmIdentifier inner = new AlgorithmIdentifier(PKCSObjectIdentifiers.sha384WithRSAEncryption, DERNull.INSTANCE);
        AlgorithmIdentifier outer = new AlgorithmIdentifier(PKCSObjectIdentifiers.sha256WithRSAEncryption, DERNull.INSTANCE);
        TbsEnvelope env = TbsEnvelope.builder()
                .kind(CertKind.PKC)
                .tbsDerB64(b64(AlgorithmCmdTbsTestData.pkcTbs(inner)))
                .sigAlgDerB64(b64(outer.getEncoded()))
                .build();
        Assertions.assertEquals(ClientExitCodes.VALIDATION_FAILED.code(), assembleWithLocalKey(env, tempFile("assembled-", ".der")));
    }

    @Test
    public void testTbsOfTheWrongTypeIsRejected() throws Exception {
        AlgorithmIdentifier algId = new AlgorithmIdentifier(PKCSObjectIdentifiers.sha256WithRSAEncryption, DERNull.INSTANCE);
        TbsEnvelope env = TbsEnvelope.builder()
                .kind(CertKind.AC)
                .tbsDerB64(b64(AlgorithmCmdTbsTestData.pkcTbs(algId)))
                .sigAlgDerB64(b64(algId.getEncoded()))
                .build();
        Assertions.assertEquals(ClientExitCodes.VALIDATION_FAILED.code(), assembleWithLocalKey(env, tempFile("assembled-", ".der")));
    }
}

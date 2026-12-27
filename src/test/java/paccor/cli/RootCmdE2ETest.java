package paccor.cli;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

class RootCmdE2ETest extends TestSupport {

    @Test
    void testTbsGenAssembleValidateFlow() throws Exception {
        Path tempDir = tempDir();
        Path env = tempDir.resolve("env.json");
        Path out = tempDir.resolve("assembled.bin");

        // tbsgen: minimal stub creates envelope
        int rc1 = RootCmd.commandLine().execute(
                "certgen",
                "--out", env.toString()
        );
        Assertions.assertEquals(0, rc1, "certgen should exit 0");
        Assertions.assertTrue(Files.exists(env), "Envelope should be created");
        String json = Files.readString(env);
        Assertions.assertTrue(json.contains("tbsDerB64") || json.contains("type"), "Envelope JSON should be present");

        // assemble: stub writes a file
        int rc2 = RootCmd.commandLine().execute(
                "assemble",
                "--in", env.toString(),
                "--out", out.toString()
        );
        Assertions.assertEquals(0, rc2, "assemble should exit 0");
        Assertions.assertTrue(Files.exists(out), "Assembled output should be created");

        // validate: show usage (no signer present in this smoke test)
        int rc3 = RootCmd.commandLine().execute(
                "validate",
                "--help"
        );
        Assertions.assertEquals(0, rc3, "validate --help should exit 0");
    }

    @Test
    void testVersionOptionPrintsVersion() throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        PrintStream original = System.out;
        try {
            System.setOut(new PrintStream(out, true, StandardCharsets.UTF_8));
            int rc = RootCmd.commandLine().execute("--version");
            Assertions.assertEquals(0, rc);
        } finally {
            System.setOut(original);
        }

        Assertions.assertFalse(out.toString(StandardCharsets.UTF_8).isBlank());
    }

    @Test
    void wrappedFailureReportsItsCauseAndLeavesTheConsoleOpen() throws Exception {
        Path extensions = tempPath("extensions.json");
        Path missing = tempPath("missing.crt");
        Files.writeString(extensions, "{\"TARGETINGINFORMATION\":[{\"FILE\":\"" + missing + "\"}]}");
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        PrintStream originalOut = System.out;
        PrintStream originalErr = System.err;
        int rc;
        try {
            PrintStream capture = new PrintStream(out, true, StandardCharsets.UTF_8);
            System.setOut(capture);
            System.setErr(capture);
            rc = RootCmd.commandLine().execute(
                    "certgen",
                    "--extensions-json", extensions.toString(),
                    "--out", tempPath("env.json").toString()
            );
            System.out.println("console still open");
        } finally {
            System.setOut(originalOut);
            System.setErr(originalErr);
        }

        String text = out.toString(StandardCharsets.UTF_8);
        Assertions.assertEquals(ClientExitCodes.JSON_FILE_ERROR.code(), rc, text);
        Assertions.assertTrue(text.contains("Could not parse JSON file: " + extensions), text);
        Assertions.assertTrue(text.contains("Cause: " + missing + " does not contain a certificate."), text);
        Assertions.assertTrue(text.contains("console still open"), text);
    }

    @Test
    void testViewCommandShowsCertificateSummary() throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        PrintStream original = System.out;
        try {
            System.setOut(new PrintStream(out, true, StandardCharsets.UTF_8));
            int rc = RootCmd.commandLine().execute(
                    "view",
                    "--certificate", "src/test/resources/TestCA.cert.example.pem"
            );
            Assertions.assertEquals(0, rc);
        } finally {
            System.setOut(original);
        }

        String text = out.toString(StandardCharsets.UTF_8);
        Assertions.assertTrue(text.contains("Certificate Kind: PKC"));
        Assertions.assertTrue(text.contains("Issuer:"));
        Assertions.assertTrue(text.contains("Cryptographic Anchors:"));
    }

    @Test
    void testViewCommandListsComponentsByName() throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        PrintStream original = System.out;
        try {
            System.setOut(new PrintStream(out, true, StandardCharsets.UTF_8));
            int rc = RootCmd.commandLine().execute(
                    "view",
                    "--certificate", "src/test/resources/pc20/base_ac_tbb_v3.pem",
                    "--list-components"
            );
            Assertions.assertEquals(0, rc);
        } finally {
            System.setOut(original);
        }

        String text = out.toString(StandardCharsets.UTF_8);
        Assertions.assertTrue(text.contains("[6] TCG: Network Adapter > Ethernet Adapter (00090002)"), text);
        Assertions.assertTrue(text.contains("Model: I210 Gigabit Network Connection (157B)"), text);
        Assertions.assertTrue(text.contains("Ethernet MAC address: F4:4D:30:62:B6:D1 (F44D3062B6D1)"), text);
    }
}

package paccor.crypto;

import java.io.File;
import java.io.IOException;
import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import paccor.cli.TestSupport;
import paccor.exception.Pkcs11Exception;

/**
 * Tests how the PKCS #11 signing strategy reads its PIN.
 */
public class Pkcs11SignatureStrategyTest extends TestSupport {

    /**
     * A PIN file that cannot be read is reported with its reason, not as a missing PIN.
     * @throws IOException if the temporary directory cannot be made
     */
    @Test
    void unreadablePinFileKeepsItsReason() throws IOException {
        File pinFile = tempDir().toFile(); // a directory cannot be read as a PIN file
        Pkcs11SignatureStrategy strategy = new Pkcs11SignatureStrategy(new File("/no/such/libpkcs11.so"), null, null, "key",
                null, null, pinFile);

        Pkcs11Exception e = Assertions.assertThrows(Pkcs11Exception.class, () -> strategy.sign(new byte[] {0},
                new AlgorithmIdentifier(PKCSObjectIdentifiers.sha256WithRSAEncryption, DERNull.INSTANCE)));

        Assertions.assertTrue(e.getMessage().contains("PIN file"), e.getMessage());
        Assertions.assertInstanceOf(IOException.class, e.getCause());
    }
}

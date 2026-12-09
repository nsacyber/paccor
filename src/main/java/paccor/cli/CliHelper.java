package paccor.cli;

import java.io.Console;
import java.io.IOException;
import java.security.KeyStore;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.DERBitString;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.AttributeCertificateInfo;
import org.bouncycastle.asn1.x509.TBSCertificate;
import org.bouncycastle.util.encoders.Base64;
import paccor.exception.PaccorException;

/**
 * Helpers for the command line. Files are read with {@link paccor.io.EncodedObjectReader}.
 */
public class CliHelper {

    /**
     * Not instantiated: the class has only static members.
     */
    private CliHelper() {
    }

    /**
     * Whether Base64 text is a DER TBSCertificate.
     * @param b64 the text
     * @return true if it decodes and parses as a TBSCertificate
     */
    public static final boolean parsesAsPkc(final String b64) {
        try {
            ASN1Primitive obj = ASN1Primitive.fromByteArray(Base64.decode(b64));
            if (obj instanceof ASN1Sequence seq) {
                TBSCertificate.getInstance(seq);
                return true;
            }
        } catch (Exception ignored) {}
        return false;
    }

    /**
     * Whether Base64 text is a DER AttributeCertificateInfo.
     * @param b64 the text
     * @return true if it decodes and parses as an AttributeCertificateInfo
     */
    public static final boolean parsesAsAc(final String b64) {
        try {
            ASN1Primitive obj = ASN1Primitive.fromByteArray(Base64.decode(b64));
            if (obj instanceof ASN1Sequence seq) {
                AttributeCertificateInfo.getInstance(seq);
                return true;
            }
        } catch (Exception ignored) {}
        return false;
    }

    /**
     * Asks for a password on the console.
     * @param prompt the prompt
     * @return the password
     */
    public static final KeyStore.PasswordProtection getPassword(String prompt) {
        Console c = System.console();
        return new KeyStore.PasswordProtection(c.readPassword(prompt));
    }

    /**
     * Wraps a password given on the command line or in a file.
     * @param password the password
     * @return the password protection
     */
    public static final KeyStore.PasswordProtection passwordProtection(char[] password) {
        return new KeyStore.PasswordProtection(password);
    }

    /**
     * Assembles a DER-encoded sequence containing the provided data, algorithm identifier, and signature.
     * If an error occurs during encoding, a {@code PaccorException} is thrown.
     *
     * @param tbs the to-be-signed (TBS) data
     * @param algId the signature algorithm identifier
     * @param sig the digital signature
     * @return the DER-encoded ASN.1 sequence
     * @throws PaccorException if an I/O error occurs during DER encoding
     */
    public static final byte[] assembleDer(byte[] tbs, AlgorithmIdentifier algId, byte[] sig) throws PaccorException {
        ASN1Sequence seq;
        try {
            seq = new DERSequence(new ASN1Encodable[]{ ASN1Primitive.fromByteArray(tbs), algId, new DERBitString(sig) });
            return seq.getEncoded("DER");
        } catch (IOException e) {
            throw new PaccorException(ClientExitCodes.RUNTIME_ERROR, e);
        }
    }
}

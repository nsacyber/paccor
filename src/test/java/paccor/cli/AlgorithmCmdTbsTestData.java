package paccor.cli;

import java.io.IOException;
import java.math.BigInteger;
import java.util.Date;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.asn1.x509.Time;
import org.bouncycastle.asn1.x509.V3TBSCertificateGenerator;
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers;

/**
 * Minimal, structurally valid to-be-signed data for assemble tests.
 */
public final class AlgorithmCmdTbsTestData {
    private AlgorithmCmdTbsTestData() {}

    /**
     * @param algId the signature algorithm recorded inside the TBSCertificate
     * @return DER of a TBSCertificate with placeholder names, dates and key
     */
    public static byte[] pkcTbs(AlgorithmIdentifier algId) throws IOException {
        return pkcTbs(algId, BigInteger.ONE);
    }

    /**
     * @param algId the signature algorithm recorded inside the TBSCertificate
     * @param serial the serial number
     * @return DER of a TBSCertificate with placeholder names, dates and key
     */
    public static byte[] pkcTbs(AlgorithmIdentifier algId, BigInteger serial) throws IOException {
        V3TBSCertificateGenerator gen = new V3TBSCertificateGenerator();
        gen.setSerialNumber(new ASN1Integer(serial));
        gen.setSignature(algId);
        gen.setIssuer(new X500Name("CN=Test Issuer"));
        gen.setSubject(new X500Name("CN=Test Subject"));
        gen.setStartDate(new Time(new Date(0L)));
        gen.setEndDate(new Time(new Date(4102444800000L)));
        gen.setSubjectPublicKeyInfo(new SubjectPublicKeyInfo(
                new AlgorithmIdentifier(X9ObjectIdentifiers.id_ecPublicKey), new byte[] { 0x04 }));
        return gen.generateTBSCertificate().getEncoded("DER");
    }
}

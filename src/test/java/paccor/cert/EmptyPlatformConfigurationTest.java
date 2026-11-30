package paccor.cert;

import java.io.File;
import java.math.BigInteger;
import java.util.Date;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.cert.AttributeCertificateHolder;
import org.bouncycastle.cert.AttributeCertificateIssuer;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.X509v2AttributeCertificateBuilder;
import org.bouncycastle.openssl.jcajce.JcaPEMKeyConverter;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import paccor.io.EncodedObjectReader;
import paccor.tcg.credential.PlatformConfigurationV3;
import paccor.tcg.credential.TCGObjectIdentifier;

/**
 * A platform configuration attribute that is present but has no components or properties is an
 * empty configuration, not a missing one.
 */
class EmptyPlatformConfigurationTest {
    private static final String CA_CERT = "src/test/resources/sample_testgen1/PCTestCA.example.com.pem";
    private static final String CA_KEY = "src/test/resources/sample_testgen1/private.pem";
    private static final long DAY = 24L * 60 * 60 * 1000;

    private static byte[] attributeCertificate(ASN1Encodable platformConfiguration) throws Exception {
        X509CertificateHolder ca = EncodedObjectReader.certificate(new File(CA_CERT)).orElseThrow();
        PrivateKeyInfo key = EncodedObjectReader.privateKey(new File(CA_KEY)).orElseThrow();
        Date now = new Date();
        X509v2AttributeCertificateBuilder builder = new X509v2AttributeCertificateBuilder(
                new AttributeCertificateHolder(ca),
                new AttributeCertificateIssuer(ca.getSubject()),
                BigInteger.TEN,
                new Date(now.getTime() - DAY),
                new Date(now.getTime() + DAY));
        if (platformConfiguration != null) {
            builder.addAttribute(TCGObjectIdentifier.tcgAtPlatformConfigurationV3, platformConfiguration);
        }
        return builder.build(new JcaContentSignerBuilder("SHA256withRSA")
                .build(new JcaPEMKeyConverter().getPrivateKey(key))).getEncoded();
    }

    @Test
    void presentButEmptyConfiguration_isEmptyNotMissing() throws Exception {
        PlatformCertificate certificate = PlatformCertificate.load(attributeCertificate(new DERSequence()));

        Assertions.assertNotNull(certificate);
        Assertions.assertTrue(certificate.hasPcv3());
        PlatformConfigurationV3 pcV3 = certificate.canonicalizedPlatformConfigurationV3();
        Assertions.assertNotNull(pcV3);
        Assertions.assertNotNull(pcV3.getPlatformComponents());
        Assertions.assertTrue(pcV3.getPlatformComponents().isEmpty());
    }

    @Test
    void absentConfiguration_isMissing() throws Exception {
        PlatformCertificate certificate = PlatformCertificate.load(attributeCertificate(null));

        Assertions.assertNotNull(certificate);
        Assertions.assertNull(certificate.canonicalizedPlatformConfigurationV3());
    }
}

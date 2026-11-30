package paccor.cert;

import java.io.ByteArrayOutputStream;
import java.io.OutputStream;
import java.math.BigInteger;
import java.util.Date;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.DERTaggedObject;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.AttributeCertificateInfo;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.Holder;
import org.bouncycastle.asn1.x509.IssuerSerial;
import org.bouncycastle.asn1.x509.ObjectDigestInfo;
import org.bouncycastle.cert.AttributeCertificateHolder;
import org.bouncycastle.cert.AttributeCertificateIssuer;
import org.bouncycastle.cert.X509v2AttributeCertificateBuilder;
import org.bouncycastle.operator.ContentSigner;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

/**
 * Every Holder passed to {@link TbsEncoder#attributeCertificateHolder(Holder)} must come out of an attribute
 * certificate encoded exactly as it went in.
 */
public class TbsEncoderAttributeCertificateTest {
    private static final X500Name ISSUER = new X500Name("C=US,O=Example,CN=EK CA");
    private static final GeneralNames ISSUER_NAMES = new GeneralNames(new GeneralName(ISSUER));
    private static final AlgorithmIdentifier SIGNATURE = new AlgorithmIdentifier(PKCSObjectIdentifiers.sha256WithRSAEncryption);

    @Test
    void issuerAndSerialHolderIsKeptExactly() throws Exception {
        Holder holder = new Holder(new IssuerSerial(ISSUER_NAMES, new BigInteger("282109687699235340281031749440317701767684388039")));

        Assertions.assertArrayEquals(holder.getEncoded(), encodedHolder(TbsEncoder.attributeCertificateHolder(holder)));
    }

    @Test
    void entityNameHolderIsKeptExactly() throws Exception {
        Holder holder = new Holder(ISSUER_NAMES);

        Assertions.assertArrayEquals(holder.getEncoded(), encodedHolder(TbsEncoder.attributeCertificateHolder(holder)));
    }

    @Test
    void holderFormsWithoutAPublicConstructorAreKeptExactly() throws Exception {
        GeneralNames twoNames = new GeneralNames(new GeneralName[] {
                new GeneralName(ISSUER), new GeneralName(new X500Name("CN=Second"))});
        GeneralNames uri = new GeneralNames(new GeneralName(GeneralName.uniformResourceIdentifier, "https://example.com/ek"));
        ObjectDigestInfo digest = new ObjectDigestInfo(ObjectDigestInfo.publicKey, null,
                new AlgorithmIdentifier(new ASN1ObjectIdentifier("2.16.840.1.101.3.4.2.1")), new byte[32]);
        IssuerSerial issuerSerial = new IssuerSerial(twoNames, BigInteger.TEN);
        Holder combined = Holder.getInstance(new DERSequence(new ASN1Encodable[] {
                new DERTaggedObject(false, 0, issuerSerial), new DERTaggedObject(false, 1, uri),
                new DERTaggedObject(false, 2, digest)}));

        for (Holder holder : new Holder[] {new Holder(twoNames), new Holder(uri), new Holder(digest),
                new Holder(issuerSerial), combined}) {
            Assertions.assertArrayEquals(holder.getEncoded(), encodedHolder(TbsEncoder.attributeCertificateHolder(holder)));
        }
    }

    /**
     * The Holder as BouncyCastle's builder encodes it into an attribute certificate.
     */
    private static byte[] encodedHolder(AttributeCertificateHolder holder) throws Exception {
        ByteArrayOutputStream tbs = new ByteArrayOutputStream();
        new X509v2AttributeCertificateBuilder(holder, new AttributeCertificateIssuer(ISSUER), BigInteger.ONE,
                new Date(0), new Date(86_400_000L)).build(new ContentSigner() {
            @Override public AlgorithmIdentifier getAlgorithmIdentifier() { return SIGNATURE; }
            @Override public OutputStream getOutputStream() { return tbs; }
            @Override public byte[] getSignature() { return new byte[] {0}; }
        });
        return AttributeCertificateInfo.getInstance(tbs.toByteArray()).getHolder().getEncoded();
    }
}

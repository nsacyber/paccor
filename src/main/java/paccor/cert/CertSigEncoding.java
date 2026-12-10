package paccor.cert;

/**
 * How a signing service returns an ECDSA signature.
 */
public enum CertSigEncoding {
    /**
     * The DER encoding of Ecdsa-Sig-Value (RFC 3279), as certificates hold it.
     */
    DER,
    /**
     * The raw r || s encoding of IEEE P1363, converted to DER before it is placed in a certificate.
     */
    P1363
}

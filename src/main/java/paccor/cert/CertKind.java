package paccor.cert;

import paccor.io.PemType;

/**
 * Represents the kind of certificate.
 */
public enum CertKind {
    /**
     * Attribute Certificate
     */
    AC,
    /**
     * Public Key Certificate
     */
    PKC;

    /**
     * The PEM type of this kind of certificate.
     * @return the PEM type certificates of this kind are written as
     */
    public PemType pemType() {
        return this == AC ? PemType.ATTRIBUTE_CERTIFICATE : PemType.CERTIFICATE;
    }
}
package paccor.crypto;

import java.security.PrivateKey;
import lombok.Builder;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.cert.X509CertificateHolder;

/**
 * A private key, with its certificate if one came with it.
 * @param privateKey the private key
 * @param jcePrivateKey the same key for the JCA, when it was read through a key store
 * @param certificate the certificate, if any
 */
@Builder
public record X509Credential(PrivateKeyInfo privateKey, PrivateKey jcePrivateKey, X509CertificateHolder certificate) {
}

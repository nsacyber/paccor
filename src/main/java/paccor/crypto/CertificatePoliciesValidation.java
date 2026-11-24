package paccor.crypto;

import java.util.Optional;
import org.bouncycastle.asn1.x509.CertificatePolicies;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.path.CertPathValidation;
import org.bouncycastle.cert.path.CertPathValidationContext;
import org.bouncycastle.cert.path.CertPathValidationException;
import org.bouncycastle.util.Memoable;

/**
 * Processes the certificate policies extension under the RFC 5280 defaults of an initial policy set of
 * anyPolicy with no explicit policy required. Under those defaults any well-formed certificatePolicies
 * extension is acceptable, so this validation checks that the extension decodes and marks it handled. That lets
 * paths through CAs that mark certificatePolicies critical, as many TPM vendor CAs do, validate.
 * <p>
 * Policy constraints, policy mappings, and inhibitAnyPolicy are not processed.
 */
final class CertificatePoliciesValidation implements CertPathValidation {
    @Override
    public void validate(CertPathValidationContext context, X509CertificateHolder certificate)
            throws CertPathValidationException {
        Optional<Extension> extension = Optional.ofNullable(certificate.getExtension(Extension.certificatePolicies));
        if (extension.isEmpty()) {
            return;
        }
        try {
            CertificatePolicies.getInstance(extension.get().getParsedValue());
        } catch (RuntimeException e) {
            throw new CertPathValidationException("Malformed certificate policies extension in " + certificate.getSubject(), e);
        }
        context.addHandledExtension(Extension.certificatePolicies);
    }

    @Override
    public Memoable copy() {
        return new CertificatePoliciesValidation();
    }

    @Override
    public void reset(Memoable other) {
        // Stateless.
    }
}

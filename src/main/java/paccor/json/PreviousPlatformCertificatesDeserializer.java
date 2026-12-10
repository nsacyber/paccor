package paccor.json;

import paccor.cert.CertTypeResolver;
import paccor.cert.PlatformCertificate;
import java.io.File;
import paccor.model.CertificateReference;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;

/**
 * Reads the previousPlatformCertificates attribute from attributes JSON: certificate identifier traits, each given
 * directly or as a platform certificate file to identify.
 */
public class PreviousPlatformCertificatesDeserializer extends CertificateBackedTraitMapDeserializer {

    /**
     * Creates the deserializer.
     */
    public PreviousPlatformCertificatesDeserializer() {
    }

    @Override
    protected CertificateReference toReference(
            File file,
            PlatformCertificate certificate,
            JsonNode node)
            throws JacksonException {
        return CertTypeResolver.toReference(certificate);
    }
}

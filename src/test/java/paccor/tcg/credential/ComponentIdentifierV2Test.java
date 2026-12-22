package paccor.tcg.credential;

import java.io.IOException;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.DERUTF8String;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

public class ComponentIdentifierV2Test {
    /**
     * A component whose componentPlatformCert holds only hashedCertIdentifier [0] and whose componentPlatformCertUri
     * holds only uniformResourceIdentifier is read back from its encoding.
     */
    @Test
    public void testPlatformCertReferencesWithOneElementAreReadFromTheEncoding() throws IOException {
        ComponentIdentifierV2 component = ComponentIdentifierV2.builder()
                .componentClass(ComponentClassTraitTest.COMPONENT_CLASS_2)
                .componentManufacturer(new DERUTF8String("Sample Manufacturer"))
                .componentModel(new DERUTF8String("Sample Model"))
                .componentPlatformCert(CertificateIdentifier.builder()
                        .hashedCertIdentifier(CertificateIdentifierTraitTest.CI_1_HASHED_CI).build())
                .componentPlatformCertUri(URITraitTest.URI_2)
                .build();

        ComponentIdentifierV2 parsed = ComponentIdentifierV2.getInstance(ASN1Primitive.fromByteArray(component.getEncoded()));

        Assertions.assertEquals(component.getComponentPlatformCert(), parsed.getComponentPlatformCert());
        Assertions.assertEquals(component.getComponentPlatformCertUri(), parsed.getComponentPlatformCertUri());
    }
}

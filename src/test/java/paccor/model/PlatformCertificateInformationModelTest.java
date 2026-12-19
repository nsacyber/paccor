package paccor.model;

import java.io.File;
import java.io.IOException;
import java.nio.file.Paths;
import java.util.List;
import org.bouncycastle.asn1.DERUTF8String;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import paccor.cert.CertKind;
import paccor.cert.PlatformCertificate;
import paccor.exception.JsonException;
import paccor.json.AttributesJsonHelper;
import paccor.json.HardwareManifestJsonHelper;
import paccor.json.ObjectMapperFactory;
import paccor.normalization.PlatformConfigurationNormalizer;
import paccor.json.TraitMapDeserializerTest;
import paccor.tcg.credential.*;

public class PlatformCertificateInformationModelTest {
    private static final String COMP_JSON_LEGACY = "src/test/resources/tutorials/v2/components.json";
    private static final String COMP_JSON_WITH_TRAITS = "src/test/resources/tutorials/v2/componentswithtraits.json";
    private static final String COMP_JSON_BARE_BONES = "src/test/resources/bare-bones-config/base-bare-bones-componentlist.json";
    private static final String COMP_JSON_V3_ADV = "src/test/resources/sample_testgen1/localhost-componentlistv3adv.json";
    private static final String TEST_PLATFORM_CERT = "src/test/resources/sample_testgen1/platform_cert.20250909102720.crt";
    private static final String TEST_PUBLIC_KEY_CERT = "src/test/resources/TestCA.cert.example.pem";
    private static final String TEST_PC20_CERT = "src/test/resources/pc20/base_ac_tbb_v3.pem";

    @Test
    public void applyHardwareManifestV11UsesV3Projection() {
        File compWithTraitsFile = Paths.get(COMP_JSON_WITH_TRAITS).toFile();
        Assertions.assertTrue(compWithTraitsFile.exists(), "Test file should exist");

        HardwareManifestJsonHelper hw = HardwareManifestJsonHelper.readComponents(compWithTraitsFile);
        Assertions.assertNotNull(hw);
        Assertions.assertNotNull(hw.pcV3());

        PlatformCertificateInformationModel pi = new PlatformCertificateInformationModel();
        pi.applyHardwareManifest(hw);

        Assertions.assertNotNull(pi.getPlatformConfiguration(), "Canonical platform configuration should be preserved");
        Assertions.assertNotNull(pi.getPlatformConfiguration().getPlatformComponents(), "V3 components should be preserved canonically");
        Assertions.assertEquals(
                hw.pcV3().getPlatformComponents().size(),
                pi.getPlatformConfiguration().getPlatformComponents().size(),
                "Canonical component count should match V3 platform components");
    }

    /**
     * A component written as legacy fields plus traits of its own keeps those traits in the certificate's platform
     * configuration, and the manifest's URI fields are kept with it.
     */
    @Test
    public void componentWithLegacyFieldsAndTraitsKeepsItsTraits() {
        UTF8StringTrait serial = UTF8StringTrait.builder()
                .traitCategory(TCGObjectIdentifier.tcgTrCatComponentSerial)
                .traitRegistry(TCGObjectIdentifier.tcgTrRegNone)
                .traitValue(new DERUTF8String("SERIAL-FROM-TRAIT"))
                .build();
        String json = """
                {"COMPONENTS": [{"COMPONENTCLASS": {"COMPONENTCLASSREGISTRY": "2.23.133.18.3.1", "COMPONENTCLASSVALUE": "00020001"},
                                 "MANUFACTURER": "m", "MODEL": "x", "traits": [%s]}],
                 "PROPERTIESURI": {"UNIFORMRESOURCEIDENTIFIER": "./allcomponents.sh"}}
                """.formatted(ObjectMapperFactory.get().writeValueAsString(serial));

        PlatformCertificateInformationModel pi = new PlatformCertificateInformationModel();
        pi.applyHardwareManifest(HardwareManifestJsonHelper.fromJson(json));

        List<TraitMap> components = pi.getPlatformConfiguration().getPlatformComponents();
        Assertions.assertEquals(1, components.size());
        Assertions.assertTrue(TraitCollection.from(components.getFirst())
                        .firstStringWithCategory(TCGObjectIdentifier.tcgTrCatComponentSerial)
                        .filter("SERIAL-FROM-TRAIT"::equals)
                        .isPresent(),
                "The component's own serial trait is kept");
        Assertions.assertEquals("./allcomponents.sh", pi.getPlatformPropertiesUri());
    }

    /**
     * A manifest of legacy components only is read as before: one trait per field.
     * @throws IOException if a configuration cannot be encoded
     */
    @Test
    public void legacyComponentsAreReadAsVersion2() throws IOException {
        HardwareManifestJsonHelper hw = HardwareManifestJsonHelper.readComponents(Paths.get(COMP_JSON_LEGACY).toFile());

        PlatformCertificateInformationModel pi = new PlatformCertificateInformationModel();
        pi.applyHardwareManifest(hw);

        PlatformConfigurationV3 pcV3 = PlatformConfigurationNormalizer.canonicalize(hw.pcV2());
        Assertions.assertNotNull(pcV3);
        Assertions.assertArrayEquals(pcV3.getEncoded(), pi.getPlatformConfiguration().getEncoded());
    }

    @Test
    public void applyAttributesCarriesResolvedCertificateObjects() throws JsonException {
        String json = """
                {
                    "previousPlatformCertificates": [
                        { "FILE": "%s" }
                    ],
                    "cryptographicAnchors": [
                        { "FILE": "%s" }
                    ]
                }
                """.formatted(TEST_PLATFORM_CERT, TEST_PUBLIC_KEY_CERT);

        AttributesJsonHelper attributes = AttributesJsonHelper.read(json);
        PlatformCertificateInformationModel pi = new PlatformCertificateInformationModel();
        pi.applyAttributes(attributes);

        Assertions.assertNotNull(pi.getPreviousPlatformCertificates());
        Assertions.assertNotNull(pi.getCryptographicAnchors());
        Assertions.assertEquals(1, sizeOf(pi.getPreviousPlatformCertificateObjects()));
        Assertions.assertEquals(1, sizeOf(pi.getCryptographicAnchorObjects()));

        CertificateReference previous = pi.getPreviousPlatformCertificateObjects().getFirst();
        Assertions.assertNotNull(previous.certKind());
        Assertions.assertNotNull(previous.certSpecVersion());
    }

    @Test
    public void applyAttributesCarriesOwnershipAndMfgAssertions() throws JsonException {
        String platformOwnerUtf8 = """
                {
                    "traitCategory": "%s",
                    "utf8": "I got 8 problems but a Trait is all of them."
                }
                """.formatted(TCGObjectIdentifier.tcgTrCatPlatformOwnership.getId());
        String json = """
                {
                    "platformOwnership": [
                        %s,%s,%s
                    ],
                    "manufacturingAssertions": [
                        %s,%s
                    ]
                }
                """.formatted(TraitMapDeserializerTest.boolJson_1, TraitMapDeserializerTest.certificateIdentifierJson_1, platformOwnerUtf8,
                TraitMapDeserializerTest.entGeoLocationJson_1, TraitMapDeserializerTest.countryOfOriginJson_1);

        AttributesJsonHelper attributes = AttributesJsonHelper.read(json);
        PlatformCertificateInformationModel pi = new PlatformCertificateInformationModel();
        pi.applyAttributes(attributes);

        Assertions.assertNotNull(pi.getPlatformOwnership());
        Assertions.assertNotNull(pi.getManufacturingAssertions());
        Assertions.assertEquals(3, sizeOf(pi.getPlatformOwnership().flattenTraits()));
        Assertions.assertEquals(2, sizeOf(pi.getManufacturingAssertions().flattenTraits()));
    }

    @Test
    public void applyHardwareManifestV20PopulatesTraitsWithoutDerivingSubjectAltName() {
        File manifestFile = Paths.get(COMP_JSON_BARE_BONES).toFile();
        Assertions.assertTrue(manifestFile.exists(), "Test file should exist");

        HardwareManifestJsonHelper hw = HardwareManifestJsonHelper.readComponents(manifestFile);
        Assertions.assertNotNull(hw);
        Assertions.assertNotNull(hw.platformTraits());

        PlatformCertificateInformationModel pi = new PlatformCertificateInformationModel();
        pi.applyHardwareManifest(hw);

        Assertions.assertNotNull(pi.getPlatformTraits());
        Assertions.assertNull(pi.getSubjectAlternativeName());
    }

    @Test
    public void applyHardwareManifestV11PopulatesTraitsWithoutDerivingSubjectAltName() {
        File manifestFile = Paths.get(COMP_JSON_BARE_BONES).toFile();
        Assertions.assertTrue(manifestFile.exists(), "Test file should exist");

        HardwareManifestJsonHelper hw = HardwareManifestJsonHelper.readComponents(manifestFile);
        Assertions.assertNotNull(hw);

        PlatformCertificateInformationModel pi = new PlatformCertificateInformationModel();
        pi.applyHardwareManifest(hw);

        Assertions.assertNotNull(pi.getPlatformTraits());
        Assertions.assertNull(pi.getSubjectAlternativeName());
    }

    @Test
    public void applyHardwareManifestV20AdvancedV3PopulatesTraitsWithoutDerivingSubjectAltName() {
        File manifestFile = Paths.get(COMP_JSON_V3_ADV).toFile();
        Assertions.assertTrue(manifestFile.exists(), "Test file should exist");

        HardwareManifestJsonHelper hw = HardwareManifestJsonHelper.readComponents(manifestFile);
        Assertions.assertNotNull(hw);
        Assertions.assertNotNull(hw.platformTraits());

        PlatformCertificateInformationModel pi = new PlatformCertificateInformationModel();
        pi.applyHardwareManifest(hw);

        Assertions.assertNotNull(pi.getPlatformTraits());
        Assertions.assertNull(pi.getSubjectAlternativeName());
    }

    @Test
    void mapsAttributeCertificateIntoCanonicalModel() {
        PlatformCertificate certificate = PlatformCertificate.load(new File(TEST_PLATFORM_CERT));

        PlatformCertificateInformationModel model = PlatformCertificateInformationModel.from(certificate);

        Assertions.assertNotNull(model);
        Assertions.assertEquals(certificate.serialNumber(), model.getCertSerialNumber());
        Assertions.assertNotNull(model.getHolder());
        Assertions.assertNull(model.getSubject());
        Assertions.assertNotNull(model.getIssuer());
        Assertions.assertNotNull(model.getTcgCredentialType());
        Assertions.assertNotNull(model.getPlatformConfiguration());
        Assertions.assertNotNull(model.getPlatformTraits());
        Assertions.assertNotNull(model.getExtensions());
        Assertions.assertSame(CertKind.AC, certificate.toReference().certKind());
    }

    @Test
    void mapsPublicKeyCertificateIntoCanonicalModel() {
        PlatformCertificate certificate = PlatformCertificate.load(new File(TEST_PUBLIC_KEY_CERT));

        PlatformCertificateInformationModel model = PlatformCertificateInformationModel.from(certificate);

        Assertions.assertNotNull(model);
        Assertions.assertEquals(certificate.serialNumber(), model.getCertSerialNumber());
        Assertions.assertNull(model.getHolder());
        Assertions.assertNotNull(model.getSubject());
        Assertions.assertNotNull(model.getIssuer());
        Assertions.assertNull(model.getPlatformConfiguration());
    }

    @Test
    void readsVersion2TbbSecurityAssertions() {
        PlatformCertificate certificate = PlatformCertificate.load(new File(TEST_PC20_CERT));
        Assertions.assertTrue(certificate.hasAttribute(TCGObjectIdentifier.tcgAtTbbSecurityAssertionsV3),
                "the fixture states its TBB security assertions as version 2.0 traits");
        Assertions.assertFalse(certificate.hasAttribute(TCGObjectIdentifier.tcgAtTbbSecurityAssertions));

        TBBSecurityAssertions assertions = PlatformCertificateInformationModel.from(certificate).getTbbSecurityAssertions();

        Assertions.assertNotNull(assertions);
        Assertions.assertTrue(assertions.getVersion().isEmpty(), "version 2.0 assertions have no version");
        Assertions.assertEquals(certificate.traitMap(TCGObjectIdentifier.tcgAtTbbSecurityAssertionsV3), assertions.toTraitMap());
    }

    private static int sizeOf(List<?> list) {
        return list != null ? list.size() : 0;
    }
}

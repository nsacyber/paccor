package paccor.model;

import java.io.File;
import java.lang.reflect.Field;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import org.bouncycastle.asn1.ASN1Boolean;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1Object;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import paccor.cert.PlatformCertificate;
import paccor.exception.JsonException;
import paccor.json.AttributesJsonHelper;
import paccor.json.DerStringDeserializer;
import paccor.json.HardwareManifestJsonHelper;
import paccor.json.ObjectMapperFactory;
import paccor.tcg.credential.ISO9000Trait;
import paccor.tcg.credential.PlatformFirmwareCapabilitiesTrait;
import paccor.tcg.credential.PlatformFirmwareCapabilitiesTraitTest;
import paccor.tcg.credential.TBBSecurityAssertions;
import paccor.tcg.credential.TCGCredentialType;
import paccor.tcg.credential.TraitMap;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.annotation.JsonDeserialize;

/**
 * Tests that the platform model's JSON reads back as the same model.
 */
public class PlatformCertificateInformationModelJsonTest {
    private static final ObjectMapper MAPPER = ObjectMapperFactory.get();

    /**
     * Each model read from a platform certificate reads back from its JSON unchanged.
     * @param path the certificate
     */
    @ParameterizedTest
    @ValueSource(strings = {
            "src/test/resources/pc20/base_ac_tbb_v3.pem",
            "src/test/resources/pc20/base_pkc.pem",
            "src/test/resources/pc20/delta_ac.pem",
            "src/test/resources/pc11/base_ac.pem",
            "src/test/resources/sample_testgen1/platform_cert.20250909102720.crt"})
    void certificateModelRoundTrips(String path) {
        PlatformCertificateInformationModel model = PlatformCertificateInformationModel.from(PlatformCertificate.load(new File(path)));

        PlatformCertificateInformationModel back = assertRoundTrips(model);

        Assertions.assertEquals(model.getPlatformConfiguration(), back.getPlatformConfiguration());
        Assertions.assertEquals(model.getTcgPlatformSpecification(), back.getTcgPlatformSpecification());
        Assertions.assertEquals(model.getTcgCredentialSpecification(), back.getTcgCredentialSpecification());
        Assertions.assertEquals(model.getPlatformTraits(), back.getPlatformTraits());
        Assertions.assertEquals(model.getPreviousPlatformCertificates(), back.getPreviousPlatformCertificates());
        Assertions.assertEquals(Optional.ofNullable(model.getHolder()).map(HolderInfo::resolvedHolder),
                Optional.ofNullable(back.getHolder()).map(HolderInfo::resolvedHolder));
    }

    /**
     * A model built from version 1.x attributes (TCPA and TPM fields included) and components reads back unchanged, as
     * certgen reloads it from its envelope.
     * @throws JsonException if the attributes cannot be read
     */
    @Test
    void inputModelRoundTripsThroughEnvelopeLoad() throws JsonException {
        PlatformCertificateInformationModel model = new PlatformCertificateInformationModel();
        model.applyAttributes(AttributesJsonHelper.read(new File("src/test/resources/tutorials/base-bare-bones-policyreference-v1.json")));
        model.applyHardwareManifest(HardwareManifestJsonHelper.readComponents(new File("src/test/resources/sample_testgen1/localhost-componentlistv3adv.json")));
        Assertions.assertNotNull(model.getTpmSpecification());
        Assertions.assertNotNull(model.getTpmSecurityAssertions());
        Assertions.assertNotNull(model.getTcpaSpecificationVersion());

        PlatformCertificateInformationModel back = PlatformCertificateInformationModel.loadOrCreate(null, model.serializeOrNull());

        Assertions.assertEquals(MAPPER.readTree(model.serializeOrNull()), MAPPER.readTree(back.serializeOrNull()));
        Assertions.assertEquals(model.getTpmSpecification(), back.getTpmSpecification());
        Assertions.assertEquals(model.getTpmSecurityAssertions(), back.getTpmSecurityAssertions());
        Assertions.assertEquals(model.getTcpaSpecificationVersion(), back.getTcpaSpecificationVersion());
        Assertions.assertEquals(model.getPlatformConfiguration(), back.getPlatformConfiguration());
    }

    /**
     * Version 2.0 TBB security assertions keep their 2.0-only traits, which the version 1.x sequence cannot state.
     */
    @Test
    void tbbSecurityAssertionsKeepVersion2Traits() {
        TBBSecurityAssertions tbb = TBBSecurityAssertions.builder()
                .iso9000Certified(ASN1Boolean.TRUE)
                .traits(TraitMap.builder().trait(PlatformFirmwareCapabilitiesTraitTest.samplePlatformFirmwareCapabilitiesTrait1()).build())
                .build();

        TBBSecurityAssertions back = assertRoundTrips(modelWith(tbb)).getTbbSecurityAssertions();

        Assertions.assertEquals(1, back.getTraits().get(PlatformFirmwareCapabilitiesTrait.class).size());
        Assertions.assertEquals(ASN1Boolean.TRUE, back.getIso9000Certified());
    }

    /**
     * Version 1.x TBB security assertions keep a version they state.
     */
    @Test
    void tbbSecurityAssertionsKeepVersion1Version() {
        TBBSecurityAssertions tbb = TBBSecurityAssertions.builder()
                .version(new ASN1Integer(1))
                .iso9000Certified(ASN1Boolean.TRUE)
                .build();

        TBBSecurityAssertions back = assertRoundTrips(modelWith(tbb)).getTbbSecurityAssertions();

        Assertions.assertEquals(Optional.of(new ASN1Integer(1)), back.getVersion());
        Assertions.assertEquals(1, back.getTraits().get(ISO9000Trait.class).size());
    }

    @Test
    void structuredJsonStillReads() {
        PlatformCertificateInformationModel model = MAPPER.readValue(
                "{\"tbbSecurityAssertions\": {\"iso9000Certified\": true, \"rtmType\": \"hybrid\"}}",
                PlatformCertificateInformationModel.class);

        Assertions.assertEquals(ASN1Boolean.TRUE, model.getTbbSecurityAssertions().getIso9000Certified());
        Assertions.assertTrue(model.getTbbSecurityAssertions().getRtmType().isPresent());
    }

    /**
     * Every ASN.1 field of the model reads back from the Base64 DER string it is written as: through its own
     * deserializer, or through DerStringDeserializer with a registered decoder.
     */
    @Test
    void everyAsn1FieldReadsItsDerString() {
        Set<Class<?>> readDerThemselves = Set.of(TraitMap.class, TCGCredentialType.class);
        List<String> unreadable = Arrays.stream(PlatformCertificateInformationModel.class.getDeclaredFields())
                .filter(field -> ASN1Object.class.isAssignableFrom(field.getType()))
                .filter(field -> !readDerThemselves.contains(field.getType()))
                .filter(field -> !readsDerString(field))
                .map(Field::getName)
                .toList();

        Assertions.assertEquals(List.of(), unreadable);
    }

    private static boolean readsDerString(Field field) {
        return Optional.ofNullable(field.getAnnotation(JsonDeserialize.class))
                .filter(annotation -> annotation.using() == DerStringDeserializer.class)
                .flatMap(annotation -> DerStringDeserializer.decoderFor(field.getType()))
                .isPresent();
    }

    private static PlatformCertificateInformationModel modelWith(TBBSecurityAssertions tbb) {
        PlatformCertificateInformationModel model = new PlatformCertificateInformationModel();
        model.setTbbSecurityAssertions(tbb);
        return model;
    }

    private static PlatformCertificateInformationModel assertRoundTrips(PlatformCertificateInformationModel model) {
        String json = model.serializeOrNull();
        Assertions.assertNotNull(json);
        PlatformCertificateInformationModel back = MAPPER.readValue(json, PlatformCertificateInformationModel.class);
        Assertions.assertEquals(MAPPER.readTree(json), MAPPER.readTree(back.serializeOrNull()));
        return back;
    }
}

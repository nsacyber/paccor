package paccor.json;

import java.util.List;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import paccor.tcg.credential.ASN1EnumBase;
import paccor.tcg.credential.AttributeStatus;
import paccor.tcg.credential.EKCertificateGenerationLocation;
import paccor.tcg.credential.EKGenerationLocation;
import paccor.tcg.credential.EKGenerationType;
import paccor.tcg.credential.EnumWithIntegerValue;
import paccor.tcg.credential.EvaluationAssuranceLevel;
import paccor.tcg.credential.EvaluationStatus;
import paccor.tcg.credential.MeasurementRootType;
import paccor.tcg.credential.PlatformFirmwareCapabilities;
import paccor.tcg.credential.PlatformFirmwareSignatureVerification;
import paccor.tcg.credential.PlatformFirmwareUpdateCompliance;
import paccor.tcg.credential.PlatformHardwareCapabilities;
import paccor.tcg.credential.RTMTypes;
import paccor.tcg.credential.SecurityLevel;
import paccor.tcg.credential.StrengthOfFunction;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.json.JsonMapper;

public class ASN1EnumBaseJsonTest {
    @Test
    public void testRecoverAttributeStatus1() {
        AttributeStatus expected = new AttributeStatus(AttributeStatus.Enumerated.added.getValue());
        String json = "{\"" + AttributeStatus.class.getSimpleName().toUpperCase() + "\": \"" + expected.getEnum().name().toLowerCase() +"\"}";
        
        JsonMapper.Builder mapperBuilder = JsonMapper.builder();
        ObjectMapper mapper = mapperBuilder.build();

        Assertions.assertEquals(expected, mapper.readValue(json, AttributeStatus.class));
    }

    @Test
    public void testRecoverAttributeStatusAlias1() {
        AttributeStatus expected = new AttributeStatus(AttributeStatus.Enumerated.added.getValue());
        String json = "{\"status\": \"" + expected.getEnum().name().toLowerCase() +"\"}";

        JsonMapper.Builder mapperBuilder = JsonMapper.builder();
        ObjectMapper mapper = mapperBuilder.build();

        Assertions.assertEquals(expected, mapper.readValue(json, AttributeStatus.class));
    }

    @Test
    public void testRecoverAttributeStatusDifferentEnumBaseKey() {
        AttributeStatus expected = new AttributeStatus(AttributeStatus.Enumerated.added.getValue());
        String json = "{\"" + StrengthOfFunction.class.getSimpleName().toUpperCase() + "\": \"" + expected.getEnum().name() +"\"}";

        JsonMapper.Builder mapperBuilder = JsonMapper.builder();
        ObjectMapper mapper = mapperBuilder.build();

        Assertions.assertEquals(expected, mapper.readValue(json, AttributeStatus.class));
    }

    @Test
    public void testRecoverAttributeStatusInvalidValue() {
        String json = "{\"" + AttributeStatus.class.getSimpleName() + "\": \"-1\"}";

        JsonMapper.Builder mapperBuilder = JsonMapper.builder();
        ObjectMapper mapper = mapperBuilder.build();

        Assertions.assertThrows(Exception.class, () -> mapper.readValue(json, AttributeStatus.class));
    }

    @Test
    public void testRecoverStrengthOfFunction1() {
        StrengthOfFunction expected = new StrengthOfFunction(StrengthOfFunction.Enumerated.high.getValue());
        String json = "{\"" + StrengthOfFunction.class.getSimpleName() + "\": \"" + expected.getEnum().getValue() +"\"}";

        JsonMapper.Builder mapperBuilder = JsonMapper.builder();
        ObjectMapper mapper = mapperBuilder.build();

        Assertions.assertEquals(expected, mapper.readValue(json, StrengthOfFunction.class));
    }

    /**
     * Checks that each type has a JSONCreator and is readable.
     */
    @Test
    public void everyEnumBackedTypeReadsANameOrANumber() {
        ObjectMapper mapper = JsonMapper.builder().build();
        List<ASN1EnumBase.Factory<?, ?>> factories = List.of(AttributeStatus.FACTORY, EKCertificateGenerationLocation.FACTORY,
                EKGenerationLocation.FACTORY, EKGenerationType.FACTORY, EvaluationAssuranceLevel.FACTORY, EvaluationStatus.FACTORY,
                MeasurementRootType.FACTORY, PlatformFirmwareCapabilities.FACTORY, PlatformFirmwareSignatureVerification.FACTORY,
                PlatformFirmwareUpdateCompliance.FACTORY, PlatformHardwareCapabilities.FACTORY, RTMTypes.FACTORY,
                SecurityLevel.FACTORY, StrengthOfFunction.FACTORY);
        factories.forEach(factory -> {
            EnumWithIntegerValue first = factory.getEnumType().getEnumConstants()[0];
            ASN1EnumBase<?> expected = factory.create(first.getValue());
            Class<?> type = expected.getClass();
            Assertions.assertEquals(expected, mapper.readValue("\"" + ((Enum<?>) first).name() + "\"", type), type.getSimpleName());
            Assertions.assertEquals(expected, mapper.readValue(String.valueOf(first.getValue()), type), type.getSimpleName());
        });
    }

    @Test
    public void enumBackedFieldsAreReadInsideOtherTypes() {
        ObjectMapper mapper = JsonMapper.builder().build();
        Assessment assessment = mapper.readValue("{\"status\": \"evaluationCompleted\", \"level\": 4}", Assessment.class);

        Assertions.assertEquals(new EvaluationStatus(EvaluationStatus.Enumerated.evaluationCompleted.getValue()), assessment.status());
        Assertions.assertEquals(new EvaluationAssuranceLevel(4), assessment.level());
    }

    record Assessment(EvaluationStatus status, EvaluationAssuranceLevel level) {}
}

package paccor.tcg.credential;

import java.io.IOException;
import org.bouncycastle.asn1.ASN1Boolean;
import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1Enumerated;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.DERIA5String;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.DERTaggedObject;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

public class CommonCriteriaMeasuresTest {

    @Test
    public void taggedStrengthOfFunctionIsNotReadAsPlus() throws IOException {
        CommonCriteriaMeasures measures = CommonCriteriaMeasures.builder()
                .version(new DERIA5String("3.1"))
                .assuranceLevel(CommonCriteriaTraitTest.CC_1_MEASURES_EAL)
                .evaluationStatus(CommonCriteriaTraitTest.CC_1_MEASURES_ES)
                .strengthOfFunction(CommonCriteriaTraitTest.CC_1_MEASURES_SOF)
                .build();

        byte[] encoded = measures.getEncoded(ASN1Encoding.DER);
        CommonCriteriaMeasures decoded = CommonCriteriaMeasures.getInstance(ASN1Sequence.getInstance(encoded));

        Assertions.assertFalse(decoded.getPlus().isTrue());
        Assertions.assertEquals(StrengthOfFunction.Enumerated.medium, decoded.getStrengthOfFunction().getEnum());
        Assertions.assertArrayEquals(encoded, decoded.getEncoded(ASN1Encoding.DER));
    }

    @Test
    public void explicitPlusRoundTrips() throws IOException {
        CommonCriteriaMeasures measures = CommonCriteriaMeasures.builder()
                .version(new DERIA5String("3.1"))
                .assuranceLevel(CommonCriteriaTraitTest.CC_1_MEASURES_EAL)
                .evaluationStatus(CommonCriteriaTraitTest.CC_1_MEASURES_ES)
                .plus(ASN1Boolean.TRUE)
                .strengthOfFunction(CommonCriteriaTraitTest.CC_1_MEASURES_SOF)
                .build();

        byte[] encoded = measures.getEncoded(ASN1Encoding.DER);
        CommonCriteriaMeasures decoded = CommonCriteriaMeasures.getInstance(ASN1Sequence.getInstance(encoded));

        Assertions.assertTrue(decoded.getPlus().isTrue());
        Assertions.assertArrayEquals(encoded, decoded.getEncoded(ASN1Encoding.DER));
    }

    @Test
    public void fipsLevelPlusAbsentDefaultsFalse() {
        ASN1EncodableVector vec = new ASN1EncodableVector();
        vec.add(new DERIA5String("140-3"));
        vec.add(new ASN1Enumerated(SecurityLevel.Enumerated.level2.getValue()));
        FIPSLevel decoded = FIPSLevel.getInstance(new DERSequence(vec));
        Assertions.assertFalse(decoded.getPlus().isTrue());

        vec.add(ASN1Boolean.TRUE);
        Assertions.assertTrue(FIPSLevel.getInstance(new DERSequence(vec)).getPlus().isTrue());
    }

    @Test
    public void nonBooleanPlusIsRejected() {
        ASN1EncodableVector vec = new ASN1EncodableVector();
        vec.add(new DERIA5String("3.1"));
        vec.add(CommonCriteriaTraitTest.CC_1_MEASURES_EAL);
        vec.add(CommonCriteriaTraitTest.CC_1_MEASURES_ES);
        vec.add(new DERIA5String("not a boolean"));
        vec.add(new DERTaggedObject(false, 0, CommonCriteriaTraitTest.CC_1_MEASURES_SOF));
        DERSequence seq = new DERSequence(vec);
        Assertions.assertThrows(IllegalArgumentException.class, () -> CommonCriteriaMeasures.getInstance(seq));
    }
}

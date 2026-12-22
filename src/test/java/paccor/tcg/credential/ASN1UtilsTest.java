package paccor.tcg.credential;

import java.io.IOException;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1GeneralizedTime;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1Object;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.ASN1TaggedObject;
import org.bouncycastle.asn1.DERIA5String;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.DERTaggedObject;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import paccor.exception.MalformedCredentialException;

public class ASN1UtilsTest {
    @Test
    public void testToASN1EncodableVectorNullInput() {
        ASN1EncodableVector result = ASN1Utils.toASN1EncodableVector(null);

        Assertions.assertNotNull(result);
        Assertions.assertEquals(0, result.size());
    }

    @Test
    public void testToASN1EncodableVectorEmptyList() {
        List<ASN1Object> input = List.of();

        ASN1EncodableVector result = ASN1Utils.toASN1EncodableVector(input);

        Assertions.assertNotNull(result);
        Assertions.assertEquals(0, result.size());
    }

    @Test
    public void testToASN1EncodableVectorValidInput() throws IOException {
        ASN1Object obj1 = new DEROctetString(FIPSLevelTraitTest.FIPS_1_SEC_LEVEL.getEncoded());
        ASN1Object obj2 = new DEROctetString(ASN1ObjectTraitTest.ASN1_DATE.getEncoded());
        TraitMap obj3 = TraitMapTest.sampleTraitMap1();
        List<ASN1Object> input = List.of(obj1, obj2, obj3);

        ASN1EncodableVector result = ASN1Utils.toASN1EncodableVector(input);

        Assertions.assertNotNull(result);
        Assertions.assertEquals(input.size(), result.size());
        Assertions.assertEquals(obj1, result.get(0));
        Assertions.assertEquals(obj2, result.get(1));
        Assertions.assertEquals(obj3, result.get(2));
    }

    @Test
    public void testParseTaggedElementsNullInput() {
        Map<Integer, ASN1TaggedObject> result = ASN1Utils.parseTaggedElements(null);

        Assertions.assertNotNull(result);
        Assertions.assertTrue(result.isEmpty());
    }

    @Test
    public void testParseTaggedElementsEmptySequence() {
        ASN1Sequence emptySeq = new DERSequence();
        Map<Integer, ASN1TaggedObject> result = ASN1Utils.parseTaggedElements(emptySeq);

        Assertions.assertNotNull(result);
        Assertions.assertTrue(result.isEmpty());
    }

    @Test
    public void testParseTaggedElementsTrait1() {
        Trait<?, ?> fips = FIPSLevelTraitTest.sampleFIPSLevelTrait1(); // This function returns a trait with a description and no descriptionURI.
        Map<Integer, ASN1TaggedObject> result = ASN1Utils.parseTaggedElements((ASN1Sequence) fips.toASN1Primitive());

        Assertions.assertNotNull(result);
        Assertions.assertEquals(1, result.size());
        Assertions.assertTrue(result.containsKey(0));
        Assertions.assertEquals(fips.getDescription(), result.get(0).getBaseObject());
    }

    @Test
    public void testParseTaggedElementsTbbSecurityAssertions1() {
        TBBSecurityAssertions tbb = TBBSecurityAssertions.builder()
                .rtmType(new MeasurementRootType(MeasurementRootType.Enumerated.nonHost.getValue()))
                .build();
        Map<Integer, ASN1TaggedObject> result = ASN1Utils.parseTaggedElements((ASN1Sequence) tbb.toASN1Primitive());

        Assertions.assertNotNull(result);
        Assertions.assertEquals(1, result.size());
        Assertions.assertTrue(result.containsKey(2));
        Assertions.assertEquals(tbb.getRtmType().orElse(null), result.get(2).getBaseObject());
    }

    @Test
    public void testListUntaggedElementsNullInput() {
        List<ASN1Object> result = ASN1Utils.listUntaggedElements(null);

        Assertions.assertNotNull(result);
        Assertions.assertTrue(result.isEmpty());
    }

    @Test
    public void testListUntaggedElementsEmptySequence() {
        ASN1Sequence emptySeq = new DERSequence();
        List<ASN1Object> result = ASN1Utils.listUntaggedElements(emptySeq);

        Assertions.assertNotNull(result);
        Assertions.assertTrue(result.isEmpty());
    }

    @Test
    public void testListUntaggedElementsTrait1() {
        Trait<?, ?> fips = FIPSLevelTraitTest.sampleFIPSLevelTrait1(); // All untagged elements required.
        List<ASN1Object> result = ASN1Utils.listUntaggedElements((ASN1Sequence)fips.toASN1Primitive());

        Assertions.assertNotNull(result);
        Assertions.assertEquals(4, result.size());
        Assertions.assertEquals(fips.getTraitId(), result.get(0));
        Assertions.assertEquals(fips.getTraitCategory(), result.get(1));
        Assertions.assertEquals(fips.getTraitRegistry(), result.get(2));
        Assertions.assertEquals(fips.getTraitValue(), result.get(3));
    }

    @Test
    public void testListUntaggedElementsTbbSecurityAssertions1() {
        TBBSecurityAssertions tbb = TBBSecurityAssertions.builder()
                .rtmType(new MeasurementRootType(MeasurementRootType.Enumerated.nonHost.getValue()))
                .build();
        List<ASN1Object> result = ASN1Utils.listUntaggedElements((ASN1Sequence)tbb.toASN1Primitive());

        Assertions.assertNotNull(result);
        Assertions.assertEquals(0, result.size()); // 0 because rtmType is tagged [2]
    }

    @Test
    public void testRequireUntaggedElementsRejectsTaggedRequiredElements() {
        ASN1EncodableVector vector = new ASN1EncodableVector();
        vector.add(new org.bouncycastle.asn1.DERTaggedObject(false, 0, new ASN1Integer(1)));
        vector.add(new org.bouncycastle.asn1.DERTaggedObject(false, 1, new ASN1Integer(2)));

        MalformedCredentialException exception = Assertions.assertThrows(
                MalformedCredentialException.class,
                () -> ASN1Utils.requireUntagged(new DERSequence(vector), 2));

        Assertions.assertTrue(exception.getMessage().contains("required 2"));
        Assertions.assertTrue(exception.getMessage().contains("found 0"));
    }

    @Test
    public void testSafeGetDefaultElementFromNullSequence() {
        FIPSLevel defaultAnswer = FIPSLevelTraitTest.FIPS_1;
        Function<Object, FIPSLevel> instanceMethod = FIPSLevel::getInstance;

        FIPSLevel result = ASN1Utils.safeGetDefaultElementFromSequence(null, 0, defaultAnswer, instanceMethod);

        Assertions.assertEquals(defaultAnswer, result);
    }

    @Test
    public void testSafeGetDefaultElementFromEmptySequence() {
        ASN1Sequence emptySeq = new DERSequence();
        FIPSLevel defaultAnswer = FIPSLevelTraitTest.FIPS_1;
        Function<Object, FIPSLevel> instanceMethod = FIPSLevel::getInstance;

        FIPSLevel result = ASN1Utils.safeGetDefaultElementFromSequence(emptySeq, 0, defaultAnswer, instanceMethod);

        Assertions.assertEquals(defaultAnswer, result);
    }

    @Test
    public void testSafeGetDefaultElementFromSequenceConversionFail() {
        ASN1Object obj = ASN1ObjectTraitTest.ASN1_DATE;
        FIPSLevel defaultAnswer = FIPSLevelTraitTest.FIPS_1;
        ASN1Sequence seq = new DERSequence(obj);
        Function<Object, FIPSLevel> instanceMethod = FIPSLevel::getInstance;

        FIPSLevel result = ASN1Utils.safeGetDefaultElementFromSequence(seq, 0, defaultAnswer, instanceMethod);

        Assertions.assertEquals(defaultAnswer, result);
    }

    @Test
    public void testSafeGetDefaultElementFromSequence1() {
        FIPSLevel fips = FIPSLevelTraitTest.FIPS_1;
        FIPSLevel defaultAnswer = null;
        ASN1Sequence seq = new DERSequence(fips);
        Function<Object, FIPSLevel> instanceMethod = FIPSLevel::getInstance;

        FIPSLevel result = ASN1Utils.safeGetDefaultElementFromSequence(seq, 0, defaultAnswer, instanceMethod);

        Assertions.assertEquals(fips, result);
    }

    @Test
    public void testSafeGetDefaultElementFromSequenceBadIndex() {
        FIPSLevel fips = FIPSLevelTraitTest.FIPS_1;
        FIPSLevel defaultAnswer = null;
        ASN1Sequence seq = new DERSequence(fips);
        Function<Object, FIPSLevel> instanceMethod = FIPSLevel::getInstance;

        FIPSLevel result = ASN1Utils.safeGetDefaultElementFromSequence(seq, 1, defaultAnswer, instanceMethod);

        Assertions.assertNull(result);
    }

    @Test
    public void testSafeGetDefaultElementNullObject() {
        FIPSLevel defaultAnswer = FIPSLevelTraitTest.FIPS_1;
        Function<Object, FIPSLevel> instanceMethod = FIPSLevel::getInstance;

        FIPSLevel result = ASN1Utils.safeGetDefaultElement(null, defaultAnswer, instanceMethod);

        Assertions.assertEquals(defaultAnswer, result);
    }

    @Test
    public void testSafeGetDefaultElementConversionFail() {
        ASN1Object obj = ASN1ObjectTraitTest.ASN1_DATE;
        FIPSLevel defaultAnswer = FIPSLevelTraitTest.FIPS_1;
        Function<Object, FIPSLevel> instanceMethod = FIPSLevel::getInstance;

        ASN1Object result = ASN1Utils.safeGetDefaultElement(obj, defaultAnswer, instanceMethod);

        Assertions.assertEquals(defaultAnswer, result);
    }

    @Test
    public void testSafeGetDefaultElement1() {
        FIPSLevel fips = FIPSLevelTraitTest.FIPS_1;
        Function<Object, FIPSLevel> instanceMethod = FIPSLevel::getInstance;

        FIPSLevel result = ASN1Utils.safeGetDefaultElement(fips.toASN1Primitive(), null, instanceMethod);

        Assertions.assertEquals(fips, result);
    }

    @Test
    public void testSafeGetFirstInstanceFromNullRange() {
        FIPSLevel defaultFips = FIPSLevelTraitTest.FIPS_1;
        Function<Object, FIPSLevel> instanceMethod = FIPSLevel::getInstance;

        FIPSLevel result = ASN1Utils.safeGetFirstInstanceFromSequenceGivenRange(null, 0, 1, defaultFips, instanceMethod);

        Assertions.assertEquals(defaultFips, result);
    }

    @Test
    public void testSafeGetFirstInstanceFromEmptyRange() {
        FIPSLevel defaultFips = FIPSLevelTraitTest.FIPS_1;
        ASN1Sequence seq = new DERSequence();
        Function<Object, FIPSLevel> instanceMethod = FIPSLevel::getInstance;

        FIPSLevel result = ASN1Utils.safeGetFirstInstanceFromSequenceGivenRange(seq, 100, 1000, defaultFips, instanceMethod);

        Assertions.assertEquals(defaultFips, result);
    }

    @Test
    public void testSafeGetFirstInstanceFromBadRange() {
        FIPSLevel defaultFips = FIPSLevelTraitTest.FIPS_1;
        ASN1Sequence seq = new DERSequence(defaultFips);
        Function<Object, FIPSLevel> instanceMethod = FIPSLevel::getInstance;

        FIPSLevel result = ASN1Utils.safeGetFirstInstanceFromSequenceGivenRange(seq, 100, 1000, defaultFips, instanceMethod);

        Assertions.assertEquals(defaultFips, result);
    }

    @Test
    public void testSafeGetFirstInstanceFromRange1() {
        SecurityLevel secLevel = FIPSLevelTraitTest.FIPS_1_SEC_LEVEL;
        ASN1GeneralizedTime time = ASN1ObjectTraitTest.ASN1_DATE;
        FIPSLevel fips1 = FIPSLevelTraitTest.FIPS_1;
        ASN1Sequence seq = new DERSequence(new ASN1Object[]{secLevel, fips1, time});
        Function<Object, SecurityLevel> instanceMethod = SecurityLevel::getInstance;

        SecurityLevel result = ASN1Utils.safeGetFirstInstanceFromSequenceGivenRange(seq, 0, 1, null, instanceMethod);

        Assertions.assertNotNull(result);
        Assertions.assertEquals(secLevel, result);
    }

    @Test
    public void testSafeGetFirstInstanceFromRange2() {
        SecurityLevel secLevel = FIPSLevelTraitTest.FIPS_1_SEC_LEVEL;
        ASN1GeneralizedTime time = ASN1ObjectTraitTest.ASN1_DATE;
        FIPSLevel fips1 = FIPSLevelTraitTest.FIPS_1;
        ASN1Sequence seq = new DERSequence(new ASN1Object[]{secLevel, fips1, time});
        Function<Object, FIPSLevel> instanceMethod = FIPSLevel::getInstance;

        FIPSLevel result = ASN1Utils.safeGetFirstInstanceFromSequenceGivenRange(seq, 0, 1, null, instanceMethod);

        Assertions.assertNotNull(result);
        Assertions.assertEquals(fips1, result);
    }

    @Test
    public void testSafeGetFirstInstanceFromRange3() {
        SecurityLevel secLevel = FIPSLevelTraitTest.FIPS_1_SEC_LEVEL;
        ASN1GeneralizedTime time = ASN1ObjectTraitTest.ASN1_DATE;
        FIPSLevel fips1 = FIPSLevelTraitTest.FIPS_1;
        ASN1Sequence seq = new DERSequence(new ASN1Object[]{secLevel, fips1, time});
        Function<Object, ASN1GeneralizedTime> instanceMethod = ASN1GeneralizedTime::getInstance;

        ASN1GeneralizedTime result = ASN1Utils.safeGetFirstInstanceFromSequenceGivenRange(seq, 0, 2, null, instanceMethod);

        Assertions.assertNotNull(result);
        Assertions.assertEquals(time, result);
    }

    @Test
    public void testResizeOctetsNullArray() {
        int sequenceSize = 4;
        byte[] result = ASN1Utils.resizeOctets(sequenceSize, (byte[]) null);

        Assertions.assertNotNull(result);
        Assertions.assertEquals(sequenceSize, result.length);
        Assertions.assertArrayEquals(new byte[]{0, 0, 0, 0}, result);
    }

    @Test
    public void testResizeOctetsEmptyArray() {
        int sequenceSize = 4;
        byte[] result = ASN1Utils.resizeOctets(sequenceSize, new byte[0]);

        Assertions.assertNotNull(result);
        Assertions.assertEquals(sequenceSize, result.length);
        Assertions.assertArrayEquals(new byte[]{0, 0, 0, 0}, result);
    }

    @Test
    public void testResizeOctetsSmallerArray() {
        int sequenceSize = 4;
        byte[] input = new byte[]{1, 2};
        byte[] result = ASN1Utils.resizeOctets(sequenceSize, input);

        Assertions.assertNotNull(result);
        Assertions.assertEquals(sequenceSize, result.length);
        Assertions.assertArrayEquals(new byte[]{0, 0, 1, 2}, result);
    }

    @Test
    public void testResizeOctets1() {
        int sequenceSize = 4;
        byte[] input = new byte[]{1, 2, 3, 4};
        byte[] result = ASN1Utils.resizeOctets(sequenceSize, input);

        Assertions.assertNotNull(result);
        Assertions.assertEquals(sequenceSize, result.length);
        Assertions.assertArrayEquals(input, result);
    }

    @Test
    public void testResizeOctetsBiggerArray() {
        int sequenceSize = 4;
        byte[] input = new byte[]{1, 2, 3, 4, 5, 6};
        byte[] result = ASN1Utils.resizeOctets(sequenceSize, input);

        Assertions.assertNotNull(result);
        Assertions.assertEquals(sequenceSize, result.length);
        Assertions.assertArrayEquals(new byte[]{3, 4, 5, 6}, result);
    }

    @Test
    public void testResizeOctetsNullOctets() {
        int sequenceSize = 4;
        ASN1OctetString result = ASN1Utils.resizeOctets(sequenceSize, (ASN1OctetString) null);

        Assertions.assertNotNull(result);
        Assertions.assertArrayEquals(new byte[]{0, 0, 0, 0}, result.getOctets());
    }

    @Test
    public void testResizeOctets2() {
        int sequenceSize = 4;
        ASN1OctetString input = new DEROctetString(new byte[]{1, 2, 3, 4});
        ASN1OctetString result = ASN1Utils.resizeOctets(sequenceSize, input);

        Assertions.assertNotNull(result);
        Assertions.assertArrayEquals(input.getOctets(), result.getOctets());
    }

    @Test
    public void testResizeOctetsHex() {
        int sequenceSize = 4;
        String hexValue = "0A1B2C";
        ASN1OctetString result = ASN1Utils.resizeOctets(sequenceSize, hexValue);

        Assertions.assertNotNull(result);
        Assertions.assertArrayEquals(new byte[]{0, 10, 27, 44}, result.getOctets());
    }

    /**
     * A fixed-size value is padded, and drops only leading zero octets; one that would lose a non-zero octet is refused,
     * for a component class value and a platform class alike.
     */
    @Test
    public void resizeOctetsWithoutLossNeverChangesTheValue() {
        Assertions.assertArrayEquals(new byte[] {0, 0, 3, 3},
                ASN1Utils.resizeOctetsWithoutLoss(4, new DEROctetString(new byte[] {3, 3})).getOctets());
        Assertions.assertArrayEquals(new byte[] {0, 3, 0, 3},
                ASN1Utils.resizeOctetsWithoutLoss(4, new DEROctetString(new byte[] {0, 0, 3, 0, 3})).getOctets());
        Assertions.assertThrows(IllegalArgumentException.class,
                () -> ASN1Utils.resizeOctetsWithoutLoss(4, new DEROctetString(new byte[] {1, 0, 3, 0, 3})));
        Assertions.assertThrows(IllegalArgumentException.class, () -> ComponentClass.builder()
                .componentClassRegistry(TCGObjectIdentifier.tcgRegistryComponentClassPcie)
                .componentClassValue(new DEROctetString(new byte[] {1, 0, 2, 0, 0}))
                .build());
        Assertions.assertThrows(IllegalArgumentException.class, () -> TCGPlatformSpecification.builder()
                .version(TCGSpecificationVersion.builder().majorVersion(new ASN1Integer(2)).minorVersion(new ASN1Integer(0))
                        .revision(new ASN1Integer(1)).build())
                .platformClass(new DEROctetString(new byte[] {1, 0, 0, 0, 1}))
                .build());
    }

    @Test
    public void testGetSequenceReadsImplicitTagHoldingOneTaggedElement() throws IOException {
        ASN1Sequence identifier = new DERSequence(new DERTaggedObject(false, 0, new DERSequence(new ASN1Integer(1))));
        ASN1TaggedObject parsed = parseTagged(new DERTaggedObject(false, 5, identifier));

        Assertions.assertTrue(parsed.isExplicit(), "BouncyCastle reports a tag holding one element as EXPLICIT");
        Assertions.assertArrayEquals(identifier.getEncoded(), ASN1Utils.getSequence(parsed).getEncoded());
    }

    @Test
    public void testGetSequenceReadsImplicitTagHoldingOneUniversalElement() throws IOException {
        ASN1Sequence uriReference = new DERSequence(new DERIA5String("https://example.com/platform.cer"));
        ASN1TaggedObject parsed = parseTagged(new DERTaggedObject(false, 6, uriReference));

        Assertions.assertArrayEquals(uriReference.getEncoded(), ASN1Utils.getSequence(parsed).getEncoded());
    }

    @Test
    public void testGetSequenceReadsExplicitTag() throws IOException {
        ASN1Sequence sequence = new DERSequence(new ASN1Encodable[] {new ASN1Integer(1), new ASN1Integer(2)});
        ASN1TaggedObject parsed = parseTagged(new DERTaggedObject(true, 1, sequence));

        Assertions.assertEquals(sequence, ASN1Utils.getSequence(parsed));
    }

    private static ASN1TaggedObject parseTagged(ASN1TaggedObject tagged) throws IOException {
        return (ASN1TaggedObject) ASN1Primitive.fromByteArray(tagged.getEncoded());
    }
}

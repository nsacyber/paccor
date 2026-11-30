package paccor.cert;

import org.bouncycastle.asn1.DERUTF8String;
import org.bouncycastle.asn1.x500.AttributeTypeAndValue;
import org.bouncycastle.asn1.x500.RDN;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import paccor.tcg.credential.TCGObjectIdentifier;
import paccor.tcg.credential.TraitCollection;
import paccor.tcg.credential.TraitMap;

/**
 * Platform identifier extraction must tolerate directoryName attributes that are not platform fields,
 * RDNs, and malformed field values.
 */
class SubjectAlternativeNameTest {
    @Test
    void unknownAttributeTypesAreSkipped() {
        GeneralNames san = directoryName(
                new RDN(BCStyle.CN, new DERUTF8String("not a platform field")),
                new RDN(new ASN1ObjectIdentifier("2.23.133.2.4"), new DERUTF8String("legacy manufacturer OID")),
                new RDN(TCGObjectIdentifier.tcgAtPlatformManufacturerStr, new DERUTF8String("Acme")),
                new RDN(TCGObjectIdentifier.tcgAtPlatformModel, new DERUTF8String("Box")));

        TraitMap traits = SubjectAlternativeNameHelper.extractPlatformTraits(san, CertSpecVersion.V1_1);

        Assertions.assertNotNull(traits);
        TraitCollection collection = TraitCollection.from(traits);
        Assertions.assertEquals("Acme", collection.firstStringWithCategory(TCGObjectIdentifier.tcgTrCatPlatformManufacturer).orElseThrow());
        Assertions.assertEquals("Box", collection.firstStringWithCategory(TCGObjectIdentifier.tcgTrCatPlatformModel).orElseThrow());
    }

    @Test
    void everyValueOfAMultiValuedRdnIsRead() {
        RDN multiValued = new RDN(new AttributeTypeAndValue[] {
                new AttributeTypeAndValue(TCGObjectIdentifier.tcgAtPlatformManufacturerStr, new DERUTF8String("Manufacturer A")),
                new AttributeTypeAndValue(TCGObjectIdentifier.tcgAtPlatformSerial, new DERUTF8String("SN-1"))});

        TraitMap traits = SubjectAlternativeNameHelper.extractPlatformTraits(directoryName(multiValued), CertSpecVersion.V1_1);

        TraitCollection collection = TraitCollection.from(traits);
        Assertions.assertEquals("Manufacturer A", collection.firstStringWithCategory(TCGObjectIdentifier.tcgTrCatPlatformManufacturer).orElseThrow());
        Assertions.assertEquals("SN-1", collection.firstStringWithCategory(TCGObjectIdentifier.tcgTrCatPlatformSerial).orElseThrow());
    }

    @Test
    void malformedFieldValueIsSkippedWithoutLosingTheOthers() {
        GeneralNames san = directoryName(
                new RDN(TCGObjectIdentifier.tcgAtPlatformManufacturerId, new DERUTF8String("not a ManufacturerId")),
                new RDN(TCGObjectIdentifier.tcgAtPlatformModel, new DERUTF8String("Box")));

        TraitMap traits = SubjectAlternativeNameHelper.extractPlatformTraits(san, CertSpecVersion.V1_1);

        TraitCollection collection = TraitCollection.from(traits);
        Assertions.assertEquals("Box", collection.firstStringWithCategory(TCGObjectIdentifier.tcgTrCatPlatformModel).orElseThrow());
        Assertions.assertFalse(collection.containsCategory(TCGObjectIdentifier.tcgTrCatPlatformManufactureridentifier));
    }

    @Test
    void onlyUnknownAttributesYieldNoTraits() {
        Assertions.assertNull(SubjectAlternativeNameHelper.extractPlatformTraits(
                directoryName(new RDN(BCStyle.CN, new DERUTF8String("x"))), CertSpecVersion.V1_1));
    }

    private static GeneralNames directoryName(RDN... rdns) {
        return new GeneralNames(new GeneralName(new X500Name(rdns)));
    }
}

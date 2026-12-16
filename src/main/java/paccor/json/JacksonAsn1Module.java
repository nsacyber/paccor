package paccor.json;

import java.util.List;
import org.bouncycastle.asn1.ASN1BMPString;
import org.bouncycastle.asn1.ASN1BitString;
import org.bouncycastle.asn1.ASN1Boolean;
import org.bouncycastle.asn1.ASN1GeneralString;
import org.bouncycastle.asn1.ASN1GeneralizedTime;
import org.bouncycastle.asn1.ASN1IA5String;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1NumericString;
import org.bouncycastle.asn1.ASN1Object;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.ASN1PrintableString;
import org.bouncycastle.asn1.ASN1T61String;
import org.bouncycastle.asn1.ASN1UTF8String;
import org.bouncycastle.asn1.ASN1VisibleString;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.IssuerSerial;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import paccor.tcg.credential.ComponentAddress;
import paccor.tcg.credential.TBBSecurityAssertions;
import paccor.tcg.credential.TCGCredentialType;
import paccor.tcg.credential.TCGPlatformSpecification;
import paccor.tcg.credential.Trait;
import paccor.tcg.credential.TraitCollection;
import paccor.tcg.credential.TraitMap;
import tools.jackson.databind.module.SimpleModule;

/**
 * Jackson serializers and deserializers for the ASN.1 types paccor's JSON uses.
 */
public class JacksonAsn1Module extends SimpleModule {
    /**
     * Creates the module with paccor's serializers and deserializers.
     */
    public JacksonAsn1Module() {
        addSerializer(ASN1Object.class, new ASN1ObjectSerializer());
        addSerializer(TCGPlatformSpecification.class, new ASN1ObjectSerializer());
        addSerializer(TBBSecurityAssertions.class, new TBBSecurityAssertionsSerializer());
        // ASN.1 primitives are written in the forms their deserializers below read.
        ASN1PrimitiveSerializer primitives = new ASN1PrimitiveSerializer();
        List.of(ASN1BitString.class, ASN1BMPString.class, ASN1Boolean.class, ASN1GeneralizedTime.class, ASN1GeneralString.class,
                        ASN1IA5String.class, ASN1Integer.class, ASN1NumericString.class, ASN1ObjectIdentifier.class,
                        ASN1OctetString.class, ASN1PrintableString.class, ASN1T61String.class, ASN1UTF8String.class,
                        ASN1VisibleString.class)
                .forEach(type -> addSerializer(type, primitives));

        addDeserializer(ASN1BitString.class, new ASN1BitStringDeserializer());
        addDeserializer(ASN1BMPString.class, new ASN1BMPStringDeserializer());
        addDeserializer(ASN1Boolean.class, new ASN1BooleanDeserializer());
        addDeserializer(ASN1GeneralizedTime.class, new ASN1GeneralizedTimeDeserializer());
        addDeserializer(ASN1GeneralString.class, new ASN1GeneralStringDeserializer());
        addDeserializer(ASN1IA5String.class, new ASN1IA5StringDeserializer());
        addDeserializer(ASN1Integer.class, new ASN1IntegerDeserializer());
        addDeserializer(ASN1NumericString.class, new ASN1NumericStringDeserializer());
        addDeserializer(ASN1ObjectIdentifier.class, new ASN1ObjectIdentifierDeserializer());
        addDeserializer(ASN1OctetString.class, new ASN1OctetStringDeserializer());
        addDeserializer(ASN1PrintableString.class, new ASN1PrintableStringDeserializer());
        addDeserializer(ASN1T61String.class, new ASN1T61StringDeserializer());
        addDeserializer(ASN1UTF8String.class, new ASN1UTF8StringDeserializer());
        addDeserializer(ASN1VisibleString.class, new ASN1VisibleStringDeserializer());

        addDeserializer(AlgorithmIdentifier.class, new AlgorithmIdentifierDeserializer());
        addDeserializer(IssuerSerial.class, new IssuerSerialDeserializer());
        addDeserializer(KeyUsage.class, new KeyUsageDeserializer());
        addDeserializer(SubjectPublicKeyInfo.class, new SubjectPublicKeyInfoDeserializer());
        addDeserializer(TCGCredentialType.class, new TCGCredentialTypeDeserializer());

        addDeserializer(ComponentAddress.class, new ComponentAddressDeserializer());
        addDeserializer(Trait.class, new TraitDeserializer());
        addDeserializer(TraitCollection.class, new TraitCollectionDeserializer());
        addDeserializer(TraitMap.class, new TraitMapDeserializer());
    }
}

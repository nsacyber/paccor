package paccor.tcg.credential;

import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import org.bouncycastle.asn1.ASN1Boolean;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.DERUTF8String;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.asn1.x509.Extension;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

class OidNamesTest {
    @Test
    void namesComeFromRegisteredOidsThenX500Attributes() {
        Assertions.assertEquals("tcgTrCatComponentRevision", OidNames.name(TCGObjectIdentifier.tcgTrCatComponentRevision).orElseThrow());
        Assertions.assertEquals("subjectAlternativeName", OidNames.name(Extension.subjectAlternativeName).orElseThrow());
        Assertions.assertEquals("policyConstraints", OidNames.name(Extension.policyConstraints).orElseThrow());
        Assertions.assertEquals("CN", OidNames.name(BCStyle.CN).orElseThrow());
        Assertions.assertTrue(OidNames.name(new ASN1ObjectIdentifier("1.2.3.4.5.6.7")).isEmpty());
        Assertions.assertTrue(OidNames.name(null).isEmpty());
    }

    @Test
    void standardExtensionsPaccorDoesNotInterpretHaveNoName() {
        Assertions.assertTrue(OidNames.name(Extension.logoType).isEmpty());
        Assertions.assertEquals(Extension.logoType.getId(), OidNames.describe(Extension.logoType));
    }

    /**
     * Each TCG OID registers its name where it is declared; this test catches one declared without the registrar, or
     * below {@code NAMES_BY_OID}. The name may differ from the field name, but must resolve back to the same OID.
     */
    @Test
    void everyTcgConstantIsRegistered() {
        List<Field> tcgConstants = oidConstants(TCGObjectIdentifier.class);
        Assertions.assertFalse(tcgConstants.isEmpty());
        tcgConstants.forEach(field -> {
            ASN1ObjectIdentifier oid = value(field);
            String name = OidNames.name(oid).orElseThrow(() -> new AssertionError(field.getName() + " has no name"));
            Assertions.assertEquals(oid, OidNames.fromName(name).orElseThrow(), field.getName());
        });
    }

    @Test
    void registrarRejectsConflictingNames() {
        OidNameRegistrar registrar = new OidNameRegistrar();
        ASN1ObjectIdentifier root = registrar.root("exampleRoot", "1.2.3");
        Assertions.assertSame(root, registrar.branch(new ASN1ObjectIdentifier("1.2"), "exampleRoot", "3"),
                "registering the same name for the same OID is allowed");
        Assertions.assertThrows(IllegalStateException.class, () -> registrar.root("otherName", "1.2.3"));
        Assertions.assertThrows(IllegalStateException.class, () -> registrar.root("EXAMPLEROOT", "1.2.4"));
        Assertions.assertEquals(Map.of(root, "exampleRoot"), registrar.names());
    }

    @Test
    void describeIncludesTheOid() {
        Assertions.assertEquals("tcgAtPlatformConfigurationV3 (2.23.133.5.1.7.3)",
                OidNames.describe(TCGObjectIdentifier.tcgAtPlatformConfigurationV3));
        Assertions.assertEquals("1.2.3.4.5.6.7", OidNames.describe(new ASN1ObjectIdentifier("1.2.3.4.5.6.7")));
        Assertions.assertEquals("?", OidNames.describe(null));
    }

    @Test
    void fromNameAcceptsTcgNamesCaseInsensitivelyAndDottedOids() {
        Assertions.assertEquals(TCGObjectIdentifier.tcgTrCatComponentRevision, OidNames.fromName("TCGTRCATCOMPONENTREVISION").orElseThrow());
        Assertions.assertEquals(TCGObjectIdentifier.tcgTrCatComponentRevision, OidNames.fromName(" tcgTrCatComponentRevision ").orElseThrow());
        Assertions.assertEquals(new ASN1ObjectIdentifier("2.23.133.18.2.13"), OidNames.fromName("2.23.133.18.2.13").orElseThrow());
        Assertions.assertTrue(OidNames.fromName("noSuchName").isEmpty());
        Assertions.assertTrue(OidNames.fromName("").isEmpty());
        Assertions.assertTrue(OidNames.fromName(null).isEmpty());
    }

    @Test
    void displayStringsAreReadable() {
        Assertions.assertEquals("abc", ASN1Utils.toDisplayString(new DERUTF8String("abc")));
        Assertions.assertEquals("0a0b", ASN1Utils.toDisplayString(new DEROctetString(new byte[] {10, 11})));
        Assertions.assertEquals("true", ASN1Utils.toDisplayString(ASN1Boolean.TRUE));
        Assertions.assertEquals("7", ASN1Utils.toDisplayString(new ASN1Integer(7)));
        Assertions.assertEquals("", ASN1Utils.toDisplayString(null));
    }

    private static List<Field> oidConstants(Class<?> holder) {
        return Arrays.stream(holder.getFields())
                .filter(field -> Modifier.isStatic(field.getModifiers()))
                .filter(field -> ASN1ObjectIdentifier.class.equals(field.getType()))
                .toList();
    }

    private static ASN1ObjectIdentifier value(Field field) {
        try {
            return (ASN1ObjectIdentifier) field.get(null);
        } catch (IllegalAccessException e) {
            throw new AssertionError(field.getName(), e);
        }
    }
}

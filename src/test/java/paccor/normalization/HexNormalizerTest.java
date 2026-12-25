package paccor.normalization;

import java.lang.reflect.Constructor;
import java.util.Optional;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

/**
 * Tests for HexNormalizer utility class.
 */
class HexNormalizerTest {

    @Test
    void normalize_validHex_normalizes() {
        Assertions.assertEquals("08ab", HexNormalizer.normalize("8AB", 2));
        Assertions.assertEquals("08ab", HexNormalizer.normalize("8ab", 2));
        Assertions.assertEquals("08ab", HexNormalizer.normalize("0x8AB", 2));
        Assertions.assertEquals("08ab", HexNormalizer.normalize("0x8ab", 2));
    }

    @Test
    void normalize_withDelimiters_removesDelimiters() {
        Assertions.assertEquals("08ab", HexNormalizer.normalize("8:AB", 2));
        Assertions.assertEquals("08ab", HexNormalizer.normalize("8-AB", 2));
        Assertions.assertEquals("08ab", HexNormalizer.normalize("8 AB", 2));
    }

    @Test
    void normalize_withWhitespace_trimsAndNormalizes() {
        Assertions.assertEquals("08ab", HexNormalizer.normalize("  8AB  ", 2));
        Assertions.assertEquals("08ab", HexNormalizer.normalize("\t8AB\n", 2));
    }

    @Test
    void normalize_shortHex_zeroPads() {
        Assertions.assertEquals("0001", HexNormalizer.normalize("1", 2));
        Assertions.assertEquals("000a", HexNormalizer.normalize("a", 2));
        Assertions.assertEquals("00ff", HexNormalizer.normalize("ff", 2));
    }

    @Test
    void normalize_longHex_dropsOnlyLeadingZeros() {
        Assertions.assertEquals("abcd", HexNormalizer.normalize("0000abcd", 2));
        Assertions.assertEquals("0000000000000000", HexNormalizer.normalize("00000000000000000000000000000000", 8));
    }

    @Test
    void normalize_longHex_withSignificantDigits_isMarkedInvalid() {
        Assertions.assertEquals("?1234abcd", HexNormalizer.normalize("1234abcd", 2));
        Assertions.assertEquals("?abcd", HexNormalizer.normalize("abcd", 1));
        Assertions.assertNotEquals(HexNormalizer.normalize("abcd", 2), HexNormalizer.normalize("1abcd", 2));
    }

    @Test
    void normalize_nullOrEmpty_returnsZeroPadded() {
        Assertions.assertEquals("0000", HexNormalizer.normalize(null, 2));
        Assertions.assertEquals("0000", HexNormalizer.normalize("", 2));
        Assertions.assertEquals("000000000000", HexNormalizer.normalize("", 6));
    }

    @Test
    void normalize_invalidHex_isMarkedInvalid() {
        Assertions.assertEquals("?invalid", HexNormalizer.normalize("invalid", 2));
        Assertions.assertEquals("?xyz", HexNormalizer.normalize("xyz", 2));
        Assertions.assertEquals("?12g3", HexNormalizer.normalize("12g3", 2));
        // Invalid input must never collapse onto a valid value such as the all-zero ID.
        Assertions.assertNotEquals("0000", HexNormalizer.normalize("xyz", 2));
    }

    @Test
    void normalize_differentByteSizes() {
        Assertions.assertEquals("01", HexNormalizer.normalize("1", 1));
        Assertions.assertEquals("0001", HexNormalizer.normalize("1", 2));
        Assertions.assertEquals("00000001", HexNormalizer.normalize("1", 4));
        Assertions.assertEquals("0000000000000001", HexNormalizer.normalize("1", 8));
    }

    @Test
    void normalizeMac_validMac_normalizes() {
        Assertions.assertEquals("AABBCCDDEEFF", HexNormalizer.normalizeMac("AA:BB:CC:DD:EE:FF"));
        Assertions.assertEquals("AABBCCDDEEFF", HexNormalizer.normalizeMac("aa:bb:cc:dd:ee:ff"));
        Assertions.assertEquals("AABBCCDDEEFF", HexNormalizer.normalizeMac("AA-BB-CC-DD-EE-FF"));
        Assertions.assertEquals("AABBCCDDEEFF", HexNormalizer.normalizeMac("AABBCCDDEEFF"));
    }

    @Test
    void normalizeMac_withPeriods_normalizes() {
        Assertions.assertEquals("AABBCCDDEEFF", HexNormalizer.normalizeMac("AA.BB.CC.DD.EE.FF"));
        Assertions.assertEquals("AABBCCDDEEFF", HexNormalizer.normalizeMac("aabb.ccdd.eeff"));
    }

    @Test
    void normalizeMac_withWhitespace_trimsAndNormalizes() {
        Assertions.assertEquals("AABBCCDDEEFF", HexNormalizer.normalizeMac("  AA:BB:CC:DD:EE:FF  "));
    }

    @Test
    void normalizeMac_shortMac_zeroPads() {
        Assertions.assertEquals("0000000000AB", HexNormalizer.normalizeMac("ab"));
        Assertions.assertEquals("000000ABCDEF", HexNormalizer.normalizeMac("abcdef"));
    }

    @Test
    void normalizeMac_longMac_isRejected() {
        Assertions.assertThrows(IllegalArgumentException.class, () -> HexNormalizer.normalizeMac("aabbccddee1122"));
    }

    @Test
    void normalizeMac_nullOrEmpty_isRejected() {
        Assertions.assertThrows(IllegalArgumentException.class, () -> HexNormalizer.normalizeMac(null));
        Assertions.assertThrows(IllegalArgumentException.class, () -> HexNormalizer.normalizeMac(""));
        Assertions.assertThrows(IllegalArgumentException.class, () -> HexNormalizer.normalizeMac(" :: "));
    }

    @Test
    void normalizeMac_invalidMac_isRejected() {
        Assertions.assertThrows(IllegalArgumentException.class, () -> HexNormalizer.normalizeMac("invalid"));
        Assertions.assertThrows(IllegalArgumentException.class, () -> HexNormalizer.normalizeMac("GG:HH:II:JJ:KK:LL"));
    }

    @Test
    void hexToBytes_oddLengthOrNonHex_isEmpty() {
        Assertions.assertTrue(HexNormalizer.hexToBytes("abc").isEmpty());
        Assertions.assertTrue(HexNormalizer.hexToBytes("zz").isEmpty());
        Assertions.assertArrayEquals(new byte[] { (byte) 0xab, (byte) 0xcd }, HexNormalizer.hexToBytes("abcd").orElseThrow());
    }

    @Test
    void parseHex_validHex_parsesToInt() {
        Assertions.assertEquals(Optional.of(0x8086), HexNormalizer.parseHex("8086"));
        Assertions.assertEquals(Optional.of(0x8086), HexNormalizer.parseHex("0x8086"));
        Assertions.assertEquals(Optional.of(255), HexNormalizer.parseHex("ff"));
        Assertions.assertEquals(Optional.of(255), HexNormalizer.parseHex("FF"));
        Assertions.assertEquals(Optional.of(16), HexNormalizer.parseHex("10"));
    }

    @Test
    void parseHex_withWhitespace_trimsAndParses() {
        Assertions.assertEquals(Optional.of(0x8086), HexNormalizer.parseHex("  8086  "));
    }

    @Test
    void parseHex_nullOrEmpty_returnsNegativeOne() {
        Assertions.assertTrue(HexNormalizer.parseHex(null).isEmpty());
        Assertions.assertTrue(HexNormalizer.parseHex("").isEmpty());
    }

    @Test
    void parseHex_invalidHex_returnsNegativeOne() {
        Assertions.assertTrue(HexNormalizer.parseHex("invalid").isEmpty());
        Assertions.assertTrue(HexNormalizer.parseHex("xyz").isEmpty());
        Assertions.assertTrue(HexNormalizer.parseHex("12g3").isEmpty());
    }

    @Test
    void parseIntOrPrefixedHex_digitsAreDecimalUnlessPrefixed() {
        Assertions.assertEquals(Optional.of(24), HexNormalizer.parseIntOrPrefixedHex("24"));
        Assertions.assertEquals(Optional.of(-35), HexNormalizer.parseIntOrPrefixedHex(" -35 "));
        Assertions.assertEquals(Optional.of(0x000C), HexNormalizer.parseIntOrPrefixedHex("0x000C"));
        Assertions.assertEquals(Optional.of(0x00A1), HexNormalizer.parseIntOrPrefixedHex("0Xa1"));
        Assertions.assertTrue(HexNormalizer.parseIntOrPrefixedHex("a1").isEmpty(), "hex needs the prefix");
        Assertions.assertTrue(HexNormalizer.parseIntOrPrefixedHex("0x").isEmpty());
        Assertions.assertTrue(HexNormalizer.parseIntOrPrefixedHex("x").isEmpty());
        Assertions.assertTrue(HexNormalizer.parseIntOrPrefixedHex(null).isEmpty());
    }

    @Test
    void isHexString_validHex_returnsTrue() {
        Assertions.assertTrue(HexNormalizer.isHexString("8086"));
        Assertions.assertTrue(HexNormalizer.isHexString("0x8086"));
        Assertions.assertTrue(HexNormalizer.isHexString("ff"));
        Assertions.assertTrue(HexNormalizer.isHexString("FF"));
        Assertions.assertTrue(HexNormalizer.isHexString("0xABCDEF"));
        Assertions.assertTrue(HexNormalizer.isHexString("123456789abcdef"));
    }

    @Test
    void isHexString_withWhitespace_trimsAndChecks() {
        Assertions.assertTrue(HexNormalizer.isHexString("  8086  "));
    }

    @Test
    void isHexString_nullOrEmpty_returnsFalse() {
        Assertions.assertFalse(HexNormalizer.isHexString(null));
        Assertions.assertFalse(HexNormalizer.isHexString(""));
        Assertions.assertFalse(HexNormalizer.isHexString("   "));
    }

    @Test
    void isHexString_invalidHex_returnsFalse() {
        Assertions.assertFalse(HexNormalizer.isHexString("invalid"));
        Assertions.assertFalse(HexNormalizer.isHexString("xyz"));
        Assertions.assertFalse(HexNormalizer.isHexString("12g3"));
        Assertions.assertFalse(HexNormalizer.isHexString("Intel Corporation"));
    }

    @Test
    void constructor_throwsUnsupportedOperation() throws Exception {
        Constructor<HexNormalizer> constructor = HexNormalizer.class.getDeclaredConstructor();
        constructor.setAccessible(true);
        Exception exception = Assertions.assertThrows(Exception.class, constructor::newInstance);
        // InvocationTargetException wraps the actual UnsupportedOperationException
        Assertions.assertInstanceOf(UnsupportedOperationException.class, exception.getCause());
    }

    @Test
    void registerValueHelpers() {
        Assertions.assertTrue(HexNormalizer.isHexDigits("00C6", 4));
        Assertions.assertFalse(HexNormalizer.isHexDigits("0xC6", 4));
        Assertions.assertEquals(Optional.of(0xC6), HexNormalizer.parseHexDigits("C6", 2));
        Assertions.assertEquals(Optional.empty(), HexNormalizer.parseHexDigits("C6", 4));
        Assertions.assertTrue(HexNormalizer.isZero("0000-0000"));
        Assertions.assertFalse(HexNormalizer.isZero(""));
        Assertions.assertEquals(Optional.of("11:22:33:44:55:66"), HexNormalizer.formatOctets("112233445566", ":"));
        Assertions.assertEquals(Optional.of("99-64-DD-12"), HexNormalizer.formatOctets("9964dd12", "-"));
        Assertions.assertEquals(Optional.empty(), HexNormalizer.formatOctets("123", ":"));
    }

    @Test
    void hexDigitsAreAsciiOnly() {
        Assertions.assertTrue(HexNormalizer.isHexDigit('F'));
        Assertions.assertFalse(HexNormalizer.isHexDigit('g'));
        // ARABIC-INDIC DIGIT THREE, which Character.digit reads as 3
        Assertions.assertFalse(HexNormalizer.isHexDigits("٣", 1));
        Assertions.assertEquals("8086", HexNormalizer.leadingHexDigits("8086  Intel Corporation"));
        Assertions.assertEquals("", HexNormalizer.leadingHexDigits("XXXX  Invalid Vendor"));
        Assertions.assertEquals("", HexNormalizer.leadingHexDigits(null));
    }
}

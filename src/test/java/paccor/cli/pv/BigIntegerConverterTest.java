package paccor.cli.pv;

import java.math.BigInteger;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import picocli.CommandLine;

class BigIntegerConverterTest {
    private final BigIntegerConverter converter = new BigIntegerConverter();

    @Test
    void hexDigitsAreHexadecimalWithOrWithoutMarkers() {
        for (String text : new String[] { "1a2b", "0x1A2B", "0X1a2b", "#1a2b", "1A2Bh", " 1a2b " }) {
            Assertions.assertEquals(BigInteger.valueOf(0x1a2b), converter.convert(text), text);
        }
        Assertions.assertEquals(BigInteger.valueOf(0x10), converter.convert("10"), "digits alone are hexadecimal");
    }

    @Test
    void aSignedValueIsDecimal() {
        Assertions.assertEquals(BigInteger.valueOf(-5), converter.convert("-5"));
        Assertions.assertEquals(BigInteger.valueOf(5), converter.convert("+5"));
    }

    @Test
    void invalidTextIsAConversionError() {
        for (String text : new String[] { "", "0x", "xyz", "12:34", "-1a" }) {
            Assertions.assertThrows(CommandLine.TypeConversionException.class, () -> converter.convert(text), text);
        }
    }
}

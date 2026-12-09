package paccor.cli.pv;

import java.math.BigInteger;
import lombok.NonNull;
import paccor.normalization.HexNormalizer;
import picocli.CommandLine;

/**
 * Picocli converter for BigInteger.
 */
public class BigIntegerConverter implements CommandLine.ITypeConverter<BigInteger> {

    /**
     * Creates the converter.
     */
    public BigIntegerConverter() {
    }

    @Override
    public BigInteger convert(String value) {
        try {
            return decode(value);
        } catch (NumberFormatException e) {
            throw new CommandLine.TypeConversionException("must be a hexadecimal string or a signed decimal integer");
        }
    }

    /**
     * Decode a string into a BigInteger.
     * @param s String to decode
     * @return BigInteger
     * @throws NumberFormatException if the string cannot be decoded
     */
    public static BigInteger decode(@NonNull String s) {
        return HexNormalizer.isHexString(s)
                ? new BigInteger(HexNormalizer.normalize(s), 16)
                : new BigInteger(s.trim());
    }
}

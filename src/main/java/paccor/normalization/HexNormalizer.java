package paccor.normalization;

import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.regex.Pattern;

/**
 * Utility for normalizing hexadecimal strings for case-insensitive comparison.
 * Used by PCI ID translators and MAC address handling.
 */
public final class HexNormalizer {
    private static final Pattern INT_PATTERN = Pattern.compile("^\\d+$");

    /**
     * Prefix marking input that {@link #normalize(String, int)} could not normalize.
     * It is not a hex digit, so a marked value never equals a valid normalized value.
     */
    public static final String INVALID_PREFIX = "?";

    private HexNormalizer() {
        throw new UnsupportedOperationException("Utility class");
    }

    /**
     * Normalize a hexadecimal string to lowercase, zero-padded format.
     * Strips common prefixes (0x, 0X), suffixes (h), whitespace, colons, and hyphens.
     *
     * @param hex The hex string to normalize (e.g., "0x8AB", "8AB")
     * @return Normalized hex string
     */
    public static String normalize(String hex) {
        return Optional.ofNullable(hex)
                .map(HexNormalizer::stripFixes)
                .map(HexNormalizer::removeSeparators)
                .orElse("");
    }

    /**
     * Normalize a hexadecimal string to lowercase, zero-padded format.
     * Strips common prefixes (0x, 0X), suffixes (h), whitespace, colons, and hyphens.
     * Input that is not hexadecimal, or that has significant digits beyond the expected length,
     * is returned with an {@link #INVALID_PREFIX} so it can never equal a valid normalized value.
     *
     * @param hex The hex string to normalize (e.g., "0x8AB", "8AB")
     * @param expectedBytes Number of bytes the hex value should represent (determines padding)
     * @return Normalized hex string (e.g., "08ab" for expectedBytes=2)
     */
    public static String normalize(String hex, int expectedBytes) {
        if (hex == null || hex.isEmpty()) {
            return "0".repeat(expectedBytes * 2);
        }

        String cleaned = normalize(hex);
        if (!cleaned.matches("[0-9a-f]*")) {
            return INVALID_PREFIX + hex;
        }

        int expectedLength = expectedBytes * 2;
        if (cleaned.length() > expectedLength) {
            String dropped = cleaned.substring(0, cleaned.length() - expectedLength);
            if (!dropped.chars().allMatch(c -> c == '0')) {
                return INVALID_PREFIX + hex;
            }
            cleaned = cleaned.substring(cleaned.length() - expectedLength);
        }
        return "0".repeat(expectedLength - cleaned.length()) + cleaned;
    }

    private static String stripFixes(String hex) {
        String cleaned = hex == null ? "" : hex.trim().toLowerCase(Locale.ROOT);
        if (cleaned.startsWith("0x")) {
            cleaned = cleaned.substring(2);
        }
        if (cleaned.startsWith("#")) {
            cleaned = cleaned.substring(1);
        }
        if (cleaned.endsWith("h")) {
            cleaned = cleaned.substring(0, cleaned.length() - 1);
        }
        return cleaned;
    }

    /**
     * Removes the separators commonly written between hex digits: colons, underscores, periods, hyphens and whitespace.
     * @param text the text, possibly null
     * @return the text without separators; empty for null
     */
    public static String removeSeparators(String text) {
        return Optional.ofNullable(text)
                .map(str -> str.replaceAll("[:_.\\-\\s]", ""))
                .orElse("");
    }

    /**
     * Normalize a MAC address to uppercase hexadecimal without delimiters.
     * Handles various MAC address formats:
     * - AA:BB:CC:DD:EE:FF
     * - AA-BB-CC-DD-EE-FF
     * - AABBCCDDEEFF
     * - aa:bb:cc:dd:ee:ff
     * Input with fewer than 12 hex digits is left-padded with zeros.
     *
     * @param mac MAC address string
     * @return Normalized MAC address (12 hex characters, uppercase, no delimiters)
     * @throws IllegalArgumentException if the input is null, empty, contains non-hex characters, or has more than
     *         12 hex digits. Invalid input is never mapped to a placeholder value, because two different invalid
     *         addresses must not compare equal.
     */
    public static String normalizeMac(String mac) {
        String cleaned = Optional.ofNullable(mac)
                .map(String::trim)
                .map(str -> str.toUpperCase(Locale.ROOT))
                .map(str -> str.replaceAll("[:\\s.-]", ""))
                .orElse("");

        if (cleaned.isEmpty() || !cleaned.matches("[0-9A-F]+") || cleaned.length() > 12) {
            throw new IllegalArgumentException("Not a valid MAC address: \"" + mac + "\"");
        }

        return "0".repeat(12 - cleaned.length()) + cleaned;
    }

    /**
     * Parse a hexadecimal string to an integer value.
     * Returns -1 if the string is not a valid hex number.
     *
     * @param hex Hexadecimal string (with or without a prefix or suffix)
     * @return Integer value, or -1 on error
     */
    public static Optional<Integer> parseHex(String hex) {
        if (hex == null || hex.isEmpty()) {
            return Optional.empty();
        }

        String cleaned = normalize(hex);

        try {
            return Optional.of(Integer.parseUnsignedInt(cleaned, 16));
        } catch (NumberFormatException e) {
            return Optional.empty();
        }
    }

    /**
     * Convert a hexadecimal string to a byte array.
     * @param hex Hexadecimal string
     * @return Optional containing byte array, or empty if the input is empty, has an odd number of digits, or is not hex
     */
    public static Optional<byte[]> hexToBytes(String hex) {
        if (hex == null || hex.isEmpty()) {
            return Optional.empty();
        }

        String cleaned = normalize(hex);

        int len = cleaned.length();
        if (len % 2 != 0 || !cleaned.matches("[0-9A-Fa-f]*")) {
            return Optional.empty();
        }
        byte[] out = new byte[len / 2];
        for (int i = 0; i < len; i += 2) {
            out[i / 2] = (byte) Integer.parseInt(cleaned.substring(i, i + 2), 16);
        }
        return Optional.of(out);
    }

    /**
     * Check if a string appears to be a hexadecimal value.
     *
     * @param str String to check
     * @return true if the string looks like hex (optionally with 0x prefix or h suffix)
     */
    public static boolean isHexString(String str) {
        if (str == null || str.isEmpty()) {
            return false;
        }

        String cleaned = stripFixes(str);

        return cleaned.matches("[0-9a-f]+");
    }
    
    /**
     * Generate a list of variant forms of the given hex string.
     * Variants include transformations to upper, lowercase, common prefixes, suffixes,
     * as well as removing whitespace among other common formatting differences.
     *
     * @param hex hex string
     * @return A list of potential variant forms of the provided hex string.
     */
    public static List<String> generateHexVariants(String hex) {
        return List.of(
                hex,                         // Try as provided
                hex.toLowerCase(),           // Try lowercase
                hex.toUpperCase(),           // Try uppercase
                "0x" + hex,
                "0x" + hex.toLowerCase(),
                "0x" + hex.toUpperCase(),
                hex + "h",
                hex.toLowerCase() + "h",
                hex.toUpperCase() + "h",
                hex + "H",
                hex.toLowerCase() + "H",
                hex.toUpperCase() + "H",
                "0h" + hex,
                "0h" + hex.toLowerCase(),
                "0h" + hex.toUpperCase(),
                "x'" + hex + "'",
                "x'" + hex.toLowerCase() + "'",
                "x'" + hex.toUpperCase() + "'",
                "X'" + hex + "'",
                "X'" + hex.toLowerCase() + "'",
                "X'" + hex.toUpperCase() + "'",
                "%" + hex,
                "%" + hex.toLowerCase(),
                "%" + hex.toUpperCase(),
                "#" + hex,
                "#" + hex.toLowerCase(),
                "#" + hex.toUpperCase(),
                "#x" + hex,
                "#x" + hex.toLowerCase(),
                "#x" + hex.toUpperCase(),
                hex.replaceAll("\\s", ""),
                hex.replaceAll("\\s", "").toLowerCase(),
                hex.replaceAll("\\s", "").toUpperCase()
        );
    }

    /**
     * Check if a string is a valid integer.
     * @param str String to check
     * @return true if the string is a valid integer. Otherwise, false.
     */
    public static boolean isInteger(String str) {
        return INT_PATTERN.matcher(str.trim()).matches();
    }

    /**
     * Parses and normalizes the string to an integer value.
     *
     * @param text The input string to parse. This can be a hexadecimal or decimal integer.
     * @return Optional containing an integer or empty.
     */
    public static Optional<Integer> parseHexOrInt(String text) {
        return Optional.ofNullable(text) // If null, return Optional.empty
                .flatMap(t ->
                        isHexString(t) // Check if the text is a hex string
                        ? parseHex(t) // Parse the hex string
                        : isInteger(t) // The text was not hex, check if it is an integer
                            ? Optional.of(Integer.parseInt(t)) // Parse the integer
                            : Optional.empty()); // Else, return Optional.empty
    }

    /**
     * Parses a signed decimal integer, or a hexadecimal one marked with a 0x prefix. Unlike {@link #parseHexOrInt(String)},
     * digits alone are read as decimal, as registry values such as COSE algorithm identifiers are written.
     *
     * @param text The input string to parse (e.g., "-35", "24", "0x000C").
     * @return Optional containing an integer, or empty if the text is neither form.
     */
    public static Optional<Integer> parseIntOrPrefixedHex(String text) {
        return Optional.ofNullable(text)
                .map(String::trim)
                .flatMap(t -> t.toLowerCase(Locale.ROOT).startsWith("0x") ? parseHex(t) : parseSignedInt(t));
    }

    private static Optional<Integer> parseSignedInt(String text) {
        try {
            return Optional.of(Integer.parseInt(text));
        } catch (NumberFormatException e) {
            return Optional.empty();
        }
    }

    /**
     * Whether a string is exactly the given number of hex digits, without a prefix, suffix or separators.
     *
     * @param text the string, possibly null
     * @param digits the number of hex digits
     * @return true if the string is {@code digits} hex digits
     */
    public static boolean isHexDigits(String text, int digits) {
        return text != null && text.length() == digits && text.chars().allMatch(HexNormalizer::isHexDigit);
    }

    /**
     * Whether a character is an ASCII hex digit: 0-9, a-f or A-F.
     *
     * @param c the character
     * @return true if it is a hex digit
     */
    public static boolean isHexDigit(int c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
    }

    /**
     * The hex digits a string starts with, up to the first non-hex digit.
     *
     * @param text the string, possibly null
     * @return the leading hex digits; empty if the string does not start with one
     */
    public static String leadingHexDigits(String text) {
        if (text == null) {
            return "";
        }
        int end = 0;
        while (end < text.length() && isHexDigit(text.charAt(end))) {
            end++;
        }
        return text.substring(0, end);
    }

    /**
     * Parses a string that is exactly the given number of hex digits.
     *
     * @param text the string, possibly null
     * @param digits the number of hex digits
     * @return the value, or empty if the string is not {@code digits} hex digits
     */
    public static Optional<Integer> parseHexDigits(String text, int digits) {
        return isHexDigits(text, digits) ? Optional.of(Integer.parseUnsignedInt(text, 16)) : Optional.empty();
    }

    /**
     * Whether every digit of a hex string is zero.
     *
     * @param hex the hex string, possibly null
     * @return true if the string has digits and all are zero
     */
    public static boolean isZero(String hex) {
        String digits = normalize(hex);
        return !digits.isEmpty() && digits.chars().allMatch(c -> c == '0');
    }

    /**
     * Writes hex digits in uppercase octets joined by a separator, as MAC addresses ({@code 11:22:33:44:55:66}) and
     * EUI-64 identifiers ({@code 99-64-DD-12-78-5F-A2-37}) are commonly written.
     *
     * @param hex hex digits, in any form {@link #normalize(String)} reads
     * @param separator the separator between octets
     * @return the octets, or empty if the input is not an even number of hex digits
     */
    public static Optional<String> formatOctets(String hex, String separator) {
        String digits = normalize(hex);
        if (digits.isEmpty() || digits.length() % 2 != 0 || !digits.matches("[0-9a-f]+")) {
            return Optional.empty();
        }
        List<String> octets = new ArrayList<>();
        for (int i = 0; i < digits.length(); i += 2) {
            octets.add(digits.substring(i, i + 2).toUpperCase(Locale.ROOT));
        }
        return Optional.of(String.join(separator, octets));
    }

    /**
     * Convert a byte array to a hex string.
     * @param in The byte array to convert.
     * @return The hex string representation of the byte array.
     */
    public static String toHexString(byte[] in) {
        return HexFormat.of().formatHex(in);
    }
}

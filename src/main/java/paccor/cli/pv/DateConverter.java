package paccor.cli.pv;

import java.text.ParseException;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.time.format.ResolverStyle;
import java.util.Date;
import java.util.Optional;
import picocli.CommandLine;

/**
 * Reads a date in {@value #DATE_FORMAT} form, such as {@code 20250228}, as the start of that day in UTC: RFC 5280
 * certificate times are UTC, so the same inputs give the same certificate in every time zone.
 */
public class DateConverter implements CommandLine.ITypeConverter<Date> {

    /**
     * Creates the converter.
     */
    public DateConverter() {
    }

    /**
     * The date format the converter reads.
     */
    public static final String DATE_FORMAT = "yyyyMMdd";
    private static final DateTimeFormatter FORMATTER =
            DateTimeFormatter.ofPattern("uuuuMMdd").withResolverStyle(ResolverStyle.STRICT);

    @Override
    public Date convert(String value) throws Exception {
        try {
            return dateFromJson(value);
        } catch (ParseException e) {
            throw new CommandLine.TypeConversionException("must be a valid date in the format " + DATE_FORMAT + ".");
        }
    }

    /**
     * Parse a date in {@link #DATE_FORMAT}.
     * @param value date text
     * @return the date
     * @throws ParseException if the value is not exactly a valid date in the format
     */
    public static final Date dateFromJson(String value) throws ParseException {
        try {
            LocalDate date = LocalDate.parse(Optional.ofNullable(value).orElse(""), FORMATTER);
            return Date.from(date.atStartOfDay(ZoneOffset.UTC).toInstant());
        } catch (DateTimeParseException e) {
            ParseException pe = new ParseException("Not a valid " + DATE_FORMAT + " date: " + value, e.getErrorIndex());
            pe.initCause(e);
            throw pe;
        }
    }

    /**
     * Reads a date without throwing.
     * @param value date text
     * @return the date, or empty if the value is not a valid date in {@link #DATE_FORMAT}
     */
    public static final Optional<Date> dateFromJsonSafe(String value) {
        try {
            return Optional.of(dateFromJson(value));
        } catch (ParseException e) {
            return Optional.empty();
        }
    }
}

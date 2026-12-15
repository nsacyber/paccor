package paccor.cli.pv;

import java.text.ParseException;
import java.time.Instant;
import java.util.Date;
import java.util.TimeZone;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

public class DateConverterTest {
    @Test
    void parsesAValidDateAsTheStartOfThatDayInUtc() throws ParseException {
        Assertions.assertEquals(Date.from(Instant.parse("2025-02-28T00:00:00Z")), DateConverter.dateFromJson("20250228"));
    }

    @Test
    void parsesTheSameInstantInEveryTimeZone() throws ParseException {
        TimeZone original = TimeZone.getDefault();
        try {
            TimeZone.setDefault(TimeZone.getTimeZone("Pacific/Kiritimati"));
            Date east = DateConverter.dateFromJson("20250228");
            TimeZone.setDefault(TimeZone.getTimeZone("Pacific/Pago_Pago"));
            Assertions.assertEquals(east, DateConverter.dateFromJson("20250228"));
        } finally {
            TimeZone.setDefault(original);
        }
    }

    @Test
    void rejectsRolloverAndTrailingText() {
        Assertions.assertThrows(ParseException.class, () -> DateConverter.dateFromJson("20250230"));
        Assertions.assertThrows(ParseException.class, () -> DateConverter.dateFromJson("20251301"));
        Assertions.assertThrows(ParseException.class, () -> DateConverter.dateFromJson("20250101xyz"));
        Assertions.assertThrows(ParseException.class, () -> DateConverter.dateFromJson("2025-01-01"));
        Assertions.assertTrue(DateConverter.dateFromJsonSafe(null).isEmpty());
    }
}

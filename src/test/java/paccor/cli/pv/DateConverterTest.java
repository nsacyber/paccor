package paccor.cli.pv;

import java.text.ParseException;
import java.time.LocalDate;
import java.time.ZoneId;
import java.util.Date;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

public class DateConverterTest {
    @Test
    void parsesAValidDate() throws ParseException {
        Date expected = Date.from(LocalDate.of(2025, 2, 28).atStartOfDay(ZoneId.systemDefault()).toInstant());
        Assertions.assertEquals(expected, DateConverter.dateFromJson("20250228"));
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

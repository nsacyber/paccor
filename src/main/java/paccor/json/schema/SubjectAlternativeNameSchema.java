package paccor.json.schema;

import java.util.List;
import lombok.AllArgsConstructor;
import lombok.Getter;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import paccor.tcg.credential.EnumWithStringValue;
import paccor.tcg.credential.TCGObjectIdentifier;

/**
 * JSON keys of the platform identifiers in components JSON, with the directoryName attribute and trait category each
 * becomes in a platform certificate's subject alternative name.
 */
public final class SubjectAlternativeNameSchema {
    /**
     * Alternative JSON key for {@link #PLATFORM_MANUFACTURER_ID}: {@value}.
     */
    public static final String MANUFACTURER_ID = "manufacturerId";
    /**
     * JSON key {@value}: Platform manufacturer private enterprise number.
     */
    public static final String PLATFORM_MANUFACTURER_ID = "platformManufacturerId";
    /**
     * Alternative JSON key for {@link #PLATFORM_MANUFACTURER}: {@value}.
     */
    public static final String MANUFACTURER = "manufacturer";
    /**
     * JSON key {@value}: Platform manufacturer string.
     */
    public static final String PLATFORM_MANUFACTURER = "platformManufacturerStr";
    /**
     * Alternative JSON key for {@link #PLATFORM_MODEL}: {@value}.
     */
    public static final String MODEL = "model";
    /**
     * JSON key {@value}: Platform model string.
     */
    public static final String PLATFORM_MODEL = "platformModel";
    /**
     * Alternative JSON key for {@link #PLATFORM_SERIAL}: {@value}.
     */
    public static final String SERIAL = "serial";
    /**
     * JSON key {@value}: Platform serial string.
     */
    public static final String PLATFORM_SERIAL = "platformSerial";
    /**
     * Alternative JSON key for {@link #PLATFORM_VERSION}: {@value}.
     */
    public static final String VERSION = "version";
    /**
     * JSON key {@value}: Platform version string.
     */
    public static final String PLATFORM_VERSION = "platformVersion";

    private SubjectAlternativeNameSchema() {}

    /**
     * The platform identifiers.
     */
    @AllArgsConstructor
    @Getter
    public enum PlatformField implements JsonSchemaField, EnumWithStringValue, JsonSchemaValue {
        /**
         * Platform manufacturer string.
         */
        PLATFORM_MANUFACTURER_FIELD(
                SubjectAlternativeNameSchema.PLATFORM_MANUFACTURER,
                TCGObjectIdentifier.tcgAtPlatformManufacturerStr.getId(),
                TCGObjectIdentifier.tcgTrCatPlatformManufacturer,
                "Platform manufacturer string.",
                List.of(SubjectAlternativeNameSchema.MANUFACTURER)),
        /**
         * Platform manufacturer private enterprise number.
         */
        PLATFORM_MANUFACTURER_ID_FIELD(
                SubjectAlternativeNameSchema.PLATFORM_MANUFACTURER_ID,
                TCGObjectIdentifier.tcgAtPlatformManufacturerId.getId(),
                TCGObjectIdentifier.tcgTrCatPlatformManufactureridentifier,
                "Platform manufacturer private enterprise number.",
                List.of(SubjectAlternativeNameSchema.MANUFACTURER_ID)),
        /**
         * Platform model string.
         */
        PLATFORM_MODEL_FIELD(
                SubjectAlternativeNameSchema.PLATFORM_MODEL,
                TCGObjectIdentifier.tcgAtPlatformModel.getId(),
                TCGObjectIdentifier.tcgTrCatPlatformModel,
                "Platform model string.",
                List.of(SubjectAlternativeNameSchema.MODEL)),
        /**
         * Platform serial string.
         */
        PLATFORM_SERIAL_FIELD(
                SubjectAlternativeNameSchema.PLATFORM_SERIAL,
                TCGObjectIdentifier.tcgAtPlatformSerial.getId(),
                TCGObjectIdentifier.tcgTrCatPlatformSerial,
                "Platform serial string.",
                List.of(SubjectAlternativeNameSchema.SERIAL)),
        /**
         * Platform version string.
         */
        PLATFORM_VERSION_FIELD(
                SubjectAlternativeNameSchema.PLATFORM_VERSION,
                TCGObjectIdentifier.tcgAtPlatformVersion.getId(),
                TCGObjectIdentifier.tcgTrCatPlatformVersion,
                "Platform version string.",
                List.of(SubjectAlternativeNameSchema.VERSION));

        private final String jsonName;
        private final String value;
        private final ASN1ObjectIdentifier traitCategoryOid;
        private final String description;
        private final List<String> aliases;

        /**
         * The directoryName attribute type of the identifier.
         * @return the attribute OID, such as tcg-at-platformManufacturerStr
         */
        public ASN1ObjectIdentifier attributeOid() {
            return new ASN1ObjectIdentifier(value);
        }

        @Override
        public String getJsonValue() {
            return jsonName;
        }

        @Override
        public List<String> aliases() {
            return JsonSchemaField.super.aliases();
        }

        @Override
        public String description() {
            return description;
        }

        @Override
        public String asn1Value() {
            return value;
        }
    }
}

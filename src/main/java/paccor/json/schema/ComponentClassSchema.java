package paccor.json.schema;

import java.util.List;
import lombok.Getter;

/**
 * JSON keys of component-class.json, the names of component class values and of the SMBIOS structure values the
 * component class registries reference.
 */
public final class ComponentClassSchema {
    /**
     * JSON key {@value}: the categories of the TCG Component Class Registry.
     */
    public static final String TCG = "TCG";
    /**
     * JSON key {@value}: the structure types of the SMBIOS Component Class Registry.
     */
    public static final String SMBIOS = "SMBIOS";
    /**
     * JSON key {@value}: the interfaces of the Storage Component Class Registry.
     */
    public static final String STORAGE = "STORAGE";
    /**
     * JSON key {@value}: SMBIOS structure field values, by field name.
     */
    public static final String SMBIOS_FIELDS = "SMBIOS Fields";
    /**
     * JSON key {@value}: the class value bits a category sets.
     */
    public static final String ID = "ID";
    /**
     * JSON key {@value}: the names of a category's types, by the remaining class value bits.
     */
    public static final String TYPES = "Types";

    private ComponentClassSchema() {}

    /**
     * The registry sections.
     */
    @Getter
    public enum Field implements JsonSchemaField {
        /**
         * The categories of the TCG Component Class Registry.
         */
        TCG_FIELD(ComponentClassSchema.TCG),
        /**
         * The structure types of the SMBIOS Component Class Registry.
         */
        SMBIOS_FIELD(ComponentClassSchema.SMBIOS),
        /**
         * The interfaces of the Storage Component Class Registry.
         */
        STORAGE_FIELD(ComponentClassSchema.STORAGE),
        /**
         * SMBIOS structure field values, by field name.
         */
        SMBIOS_FIELDS_FIELD(ComponentClassSchema.SMBIOS_FIELDS);

        private final String jsonName;
        private final List<String> aliases = List.of();

        Field(String jsonName) {
            this.jsonName = jsonName;
        }
    }

    /**
     * The fields of a category.
     */
    @Getter
    public enum CategoryField implements JsonSchemaField {
        /**
         * The class value bits the category sets.
         */
        ID_FIELD(ComponentClassSchema.ID),
        /**
         * The names of the category's types.
         */
        TYPES_FIELD(ComponentClassSchema.TYPES);

        private final String jsonName;
        private final List<String> aliases = List.of();

        CategoryField(String jsonName) {
            this.jsonName = jsonName;
        }
    }
}

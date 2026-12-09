package paccor.json.schema;

import lombok.Getter;

/**
 * JSON keys of the components JSON file (hardware manifest).
 */
public final class HardwareManifestSchema {
    /**
     * JSON key {@value}: Platform identifiers accepted under the manifest PLATFORM object. Can accept fields or traits.
     */
    public static final String PLATFORM = "platform";
    /**
     * JSON key {@value}: Components Manifest. Each item may be a legacy component object or a trait-based component collection.
     */
    public static final String COMPONENTS = "components";
    /**
     * JSON key {@value}: URI reference for information about the components in the manifest.
     */
    public static final String COMPONENTS_URI = "componentsUri";
    /**
     * JSON key {@value}: Manifest property entries.
     */
    public static final String PROPERTIES = "properties";
    /**
     * JSON key {@value}: URI reference for information about the properties in the manifest.
     */
    public static final String PROPERTIES_URI = "propertiesUri";

    private HardwareManifestSchema() {}

    /**
     * The top-level fields, with their descriptions for the generated JSON schema.
     */
    @Getter
    public enum Field implements JsonSchemaField {
        /**
         * Platform identifiers accepted under the manifest PLATFORM object. Can accept fields or traits.
         */
        PLATFORM_FIELD(HardwareManifestSchema.PLATFORM,
                "Platform identifiers accepted under the manifest PLATFORM object. Can accept fields or traits."),
        /**
         * Components Manifest. Each item may be a legacy component object or a trait-based component collection.
         */
        COMPONENTS_FIELD(HardwareManifestSchema.COMPONENTS,
                "Components Manifest. Each item may be a legacy component object or a trait-based component collection."),
        /**
         * URI reference for information about the components in the manifest.
         */
        COMPONENTS_URI_FIELD(HardwareManifestSchema.COMPONENTS_URI,
                "URI reference for information about the components in the manifest."),
        /**
         * Manifest property entries.
         */
        PROPERTIES_FIELD(HardwareManifestSchema.PROPERTIES,
                "Manifest property entries."),
        /**
         * URI reference for information about the properties in the manifest.
         */
        PROPERTIES_URI_FIELD(HardwareManifestSchema.PROPERTIES_URI,
                "URI reference for information about the properties in the manifest.");

        private final String jsonName;
        private final String descriptionText;

        Field(String jsonName, String descriptionText) {
            this.jsonName = jsonName;
            this.descriptionText = descriptionText;
        }

        @Override
        public String description() {
            return descriptionText;
        }
    }
}

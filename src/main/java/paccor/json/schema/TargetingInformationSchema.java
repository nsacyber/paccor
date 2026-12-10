package paccor.json.schema;

import java.util.List;
import lombok.Getter;

/**
 * JSON keys of the Targeting Information extension in extensions JSON (RFC 5755).
 */
public final class TargetingInformationSchema {
    /**
     * JSON key {@value}: the extension.
     */
    public static final String TARGETING_INFORMATION = "targetingInformation";
    /**
     * Alternative JSON key for {@link #TARGETING_INFORMATION}: {@value}.
     */
    public static final String TARGET_INFORMATION = "targetInformation";
    /**
     * JSON key {@value}: a certificate file naming a target.
     */
    public static final String FILE = "file";

    private TargetingInformationSchema() {}

    /**
     * The extension's key in extensions JSON.
     */
    @Getter
    public enum RootField implements JsonSchemaField {
        /**
         * The Targeting Information extension.
         */
        TARGETING_INFORMATION_FIELD(TargetingInformationSchema.TARGETING_INFORMATION,
                List.of(TargetingInformationSchema.TARGET_INFORMATION));

        private final String jsonName;
        private final List<String> aliases;

        RootField(String jsonName, List<String> aliases) {
            this.jsonName = jsonName;
            this.aliases = aliases;
        }
    }

    /**
     * The fields of a target.
     */
    @Getter
    public enum Field implements JsonSchemaField {
        /**
         * A certificate file whose subject is a target.
         */
        FILE_FIELD(TargetingInformationSchema.FILE);

        private final String jsonName;

        Field(String jsonName) {
            this.jsonName = jsonName;
        }
    }
}

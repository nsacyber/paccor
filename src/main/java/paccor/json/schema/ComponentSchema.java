package paccor.json.schema;

import java.util.List;
import lombok.Getter;
import lombok.RequiredArgsConstructor;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import paccor.tcg.credential.ComponentAddressType;
import paccor.tcg.credential.EnumWithStringValue;

/**
 * JSON keys of a component in components JSON (a ComponentIdentifier of the TCG Platform Certificate Profile), with
 * their alternative keys and nested objects.
 */
public final class ComponentSchema {
    /**
     * JSON key {@value}: Component class identifying the registry and class value for this component.
     */
    public static final String COMPONENT_CLASS = "componentClass";
    /**
     * JSON key {@value}: OID identifying the component class registry.
     */
    public static final String COMPONENT_CLASS_REGISTRY = "componentClassRegistry";
    /**
     * JSON key {@value}: Registry-defined component class value.
     */
    public static final String COMPONENT_CLASS_VALUE = "componentClassValue";
    /**
     * JSON key {@value}: Component manufacturer.
     */
    public static final String MANUFACTURER = "manufacturer";
    /**
     * Alternative JSON key for {@link #MANUFACTURER}: {@value}.
     */
    public static final String COMPONENT_MANUFACTURER = "componentManufacturer";
    /**
     * JSON key {@value}: Component model.
     */
    public static final String MODEL = "model";
    /**
     * Alternative JSON key for {@link #MODEL}: {@value}.
     */
    public static final String COMPONENT_MODEL = "componentModel";
    /**
     * JSON key {@value}: Component serial number.
     */
    public static final String SERIAL = "serial";
    /**
     * Alternative JSON key for {@link #SERIAL}: {@value}.
     */
    public static final String COMPONENT_SERIAL = "componentSerial";
    /**
     * JSON key {@value}: Component revision.
     */
    public static final String REVISION = "revision";
    /**
     * Alternative JSON key for {@link #REVISION}: {@value}.
     */
    public static final String COMPONENT_REVISION = "componentRevision";
    /**
     * JSON key {@value}: Component manufacturer Private Enterprise Number.
     */
    public static final String MANUFACTURER_ID = "manufacturerId";
    /**
     * Alternative JSON key for {@link #MANUFACTURER_ID}: {@value}.
     */
    public static final String COMPONENT_MANUFACTURER_ID = "componentManufacturerId";
    /**
     * JSON key {@value}: Boolean indicating whether the component is field-replaceable.
     */
    public static final String FIELD_REPLACEABLE = "fieldReplaceable";
    /**
     * JSON key {@value}: List of component addresses (e.g., MAC addresses).
     */
    public static final String ADDRESSES = "addresses";
    /**
     * Alternative JSON key for {@link #ADDRESSES}: {@value}.
     */
    public static final String COMPONENT_ADDRESSES = "componentAddresses";
    /**
     * JSON key {@value}: Component certificate identifier.
     */
    public static final String PLATFORM_CERT = "platformCert";
    /**
     * Alternative JSON key for {@link #PLATFORM_CERT}: {@value}.
     */
    public static final String COMPONENT_PLATFORM_CERT = "componentPlatformCert";
    /**
     * JSON key {@value}: URI of the component's platform certificate.
     */
    public static final String PLATFORM_CERT_URI = "platformCertUri";
    /**
     * Alternative JSON key for {@link #PLATFORM_CERT_URI}: {@value}.
     */
    public static final String COMPONENT_PLATFORM_CERT_URI = "componentPlatformCertUri";
    /**
     * JSON key {@value}: Trait collection accepted for explicit or supplemental component traits.
     */
    public static final String TRAITS = "traits";
    /**
     * JSON key {@value}: Status: ADDED, MODIFIED, or REMOVED. For delta credentials.
     */
    public static final String STATUS = "status";
    /**
     * JSON key {@value}: Address type selector for the canonical address object.
     */
    public static final String ADDRESS_TYPE = "addressType";
    /**
     * JSON key {@value}: Normalized address value.
     */
    public static final String ADDRESS_VALUE = "addressValue";
    /**
     * JSON key {@value}: Property name.
     */
    public static final String PROPERTY_NAME = "propertyName";
    /**
     * Alternative JSON key for {@link #PROPERTY_NAME}: {@value}.
     */
    public static final String NAME = "name";
    /**
     * JSON key {@value}: Property value.
     */
    public static final String PROPERTY_VALUE = "propertyValue";
    /**
     * Alternative JSON key for {@link #PROPERTY_VALUE}: {@value}.
     */
    public static final String VALUE = "value";
    /**
     * JSON key {@value}: Optional attribute status indicating whether the property was added, modified, or removed.
     */
    public static final String PROPERTY_STATUS = "propertyStatus";
    /**
     * JSON key {@value}: uniformResourceIdentifier of a URIReference.
     */
    public static final String UNIFORM_RESOURCE_IDENTIFIER = "uniformResourceIdentifier";
    /**
     * Alternative JSON key for {@link #HASH}: {@value}.
     */
    public static final String HASH_VALUE = "hashValue";
    /**
     * JSON key {@value}: a hash algorithm.
     */
    public static final String HASH_ALGORITHM = "hashAlgorithm";
    /**
     * Alternative JSON key for {@link #HASH_ALGORITHM}: {@value}.
     */
    public static final String HASH_ALG = "hashAlg";
    /**
     * JSON key {@value}: hashOverSignatureValue of a HashedCertificateIdentifier.
     */
    public static final String HASH = "hash";
    /**
     * Alternative JSON key for {@link #HASH}: {@value}.
     */
    public static final String HASH_OVER_SIGNATURE_VALUE = "hashOverSignatureValue";
    /**
     * JSON key {@value}: a hashed certificate identifier.
     */
    public static final String HASHED_CERT_IDENTIFIER = "hashedCertIdentifier";
    /**
     * Alternative JSON key for {@link #HASHED_CERT_IDENTIFIER}: {@value}.
     */
    public static final String ATTRIBUTE_CERT_IDENTIFIER = "attributeCertIdentifier";
    /**
     * JSON key {@value}: a generic certificate identifier (IssuerSerial).
     */
    public static final String GENERIC_CERT_IDENTIFIER = "genericCertIdentifier";
    /**
     * JSON key {@value}: the issuer of an IssuerSerial.
     */
    public static final String ISSUER = "issuer";

    private ComponentSchema() {}

    /**
     * The fields of a component.
     */
    @Getter
    public enum Field implements JsonSchemaField {
        /**
         * Component class identifying the registry and class value for this component.
         */
        COMPONENT_CLASS_FIELD(ComponentSchema.COMPONENT_CLASS, List.of(),
                "Component class identifying the registry and class value for this component."),
        /**
         * Component manufacturer.
         */
        MANUFACTURER_FIELD(ComponentSchema.MANUFACTURER, List.of(ComponentSchema.COMPONENT_MANUFACTURER),
                "Component manufacturer."),
        /**
         * Component model.
         */
        MODEL_FIELD(ComponentSchema.MODEL, List.of(ComponentSchema.COMPONENT_MODEL),
                "Component model."),
        /**
         * Component serial number.
         */
        SERIAL_FIELD(ComponentSchema.SERIAL, List.of(ComponentSchema.COMPONENT_SERIAL),
                "Component serial number."),
        /**
         * Component revision.
         */
        REVISION_FIELD(ComponentSchema.REVISION, List.of(ComponentSchema.COMPONENT_REVISION),
                "Component revision."),
        /**
         * Component manufacturer Private Enterprise Number.
         */
        MANUFACTURER_ID_FIELD(ComponentSchema.MANUFACTURER_ID, List.of(ComponentSchema.COMPONENT_MANUFACTURER_ID),
                "Component manufacturer Private Enterprise Number."),
        /**
         * Boolean indicating whether the component is field-replaceable.
         */
        FIELD_REPLACEABLE_FIELD(ComponentSchema.FIELD_REPLACEABLE, List.of(),
                "Boolean indicating whether the component is field-replaceable."),
        /**
         * List of component addresses (e.g., MAC addresses).
         */
        ADDRESSES_FIELD(ComponentSchema.ADDRESSES, List.of(ComponentSchema.COMPONENT_ADDRESSES),
                "List of component addresses (e.g., MAC addresses)."),
        /**
         * Component certificate identifier.
         */
        PLATFORM_CERT_FIELD(ComponentSchema.PLATFORM_CERT, List.of(ComponentSchema.COMPONENT_PLATFORM_CERT),
                "Component certificate identifier."),
        /**
         * URI of the component's platform certificate.
         */
        PLATFORM_CERT_URI_FIELD(ComponentSchema.PLATFORM_CERT_URI, List.of(ComponentSchema.COMPONENT_PLATFORM_CERT_URI),
                "URI of the component's platform certificate."),
        /**
         * Trait collection accepted for explicit or supplemental component traits.
         */
        TRAITS_FIELD(ComponentSchema.TRAITS, List.of(),
                "Trait collection accepted for explicit or supplemental component traits."),
        /**
         * Status: ADDED, MODIFIED, or REMOVED. For delta credentials.
         */
        STATUS_FIELD(ComponentSchema.STATUS, List.of(),
                "Status: ADDED, MODIFIED, or REMOVED. For delta credentials.");

        private final String jsonName;
        private final List<String> aliases;
        private final String descriptionText;

        Field(String jsonName, List<String> aliases, String descriptionText) {
            this.jsonName = jsonName;
            this.aliases = aliases;
            this.descriptionText = descriptionText;
        }

        @Override
        public String description() {
            return descriptionText;
        }
    }

    /**
     * The fields of a ComponentClass.
     */
    @Getter
    public enum ComponentClassField implements JsonSchemaField {
        /**
         * OID identifying the component class registry.
         */
        COMPONENT_CLASS_REGISTRY_FIELD(ComponentSchema.COMPONENT_CLASS_REGISTRY,
                "OID identifying the component class registry."),
        /**
         * Registry-defined component class value.
         */
        COMPONENT_CLASS_VALUE_FIELD(ComponentSchema.COMPONENT_CLASS_VALUE,
                "Registry-defined component class value.");

        private final String jsonName;
        private final String descriptionText;

        ComponentClassField(String jsonName, String descriptionText) {
            this.jsonName = jsonName;
            this.descriptionText = descriptionText;
        }

        @Override
        public String description() {
            return descriptionText;
        }
    }

    /**
     * The fields of a ComponentAddress.
     */
    @Getter
    public enum AddressField implements JsonSchemaField {
        /**
         * Address type selector for the canonical address object.
         */
        ADDRESS_TYPE_FIELD(ComponentSchema.ADDRESS_TYPE,
                "Address type selector for the canonical address object."),
        /**
         * Normalized address value.
         */
        ADDRESS_VALUE_FIELD(ComponentSchema.ADDRESS_VALUE,
                "Normalized address value.");

        private final String jsonName;
        private final String descriptionText;

        AddressField(String jsonName, String descriptionText) {
            this.jsonName = jsonName;
            this.descriptionText = descriptionText;
        }

        @Override
        public String description() {
            return descriptionText;
        }
    }

    /**
     * Component address types, by JSON value and OID.
     */
    @Getter
    @RequiredArgsConstructor
    public enum AddressTypeValue implements EnumWithStringValue, JsonSchemaValue {
        /**
         * Ethernet MAC address.
         */
        ETHERNET_MAC("ethernetMac", ComponentAddressType.ETHERNETMAC.getValue(), "Ethernet MAC address."),
        /**
         * WLAN MAC address.
         */
        WLAN_MAC("wlanMac", ComponentAddressType.WLANMAC.getValue(), "WLAN MAC address."),
        /**
         * Bluetooth MAC address.
         */
        BLUETOOTH_MAC("bluetoothMac", ComponentAddressType.BLUETOOTHMAC.getValue(), "Bluetooth MAC address.");

        private final String jsonValue;
        private final String value;
        private final String description;

        /**
         * The address type's OID.
         * @return the tcg-address OID
         */
        public ASN1ObjectIdentifier oid() {
            return new ASN1ObjectIdentifier(value);
        }

        @Override
        public String asn1Value() {
            return value;
        }
    }

    /**
     * The fields of a platform property.
     */
    @Getter
    public enum PropertyField implements JsonSchemaField {
        /**
         * Property name.
         */
        PROPERTY_NAME_FIELD(ComponentSchema.PROPERTY_NAME, List.of(ComponentSchema.NAME),
                "Property name."),
        /**
         * Property value.
         */
        PROPERTY_VALUE_FIELD(ComponentSchema.PROPERTY_VALUE, List.of(ComponentSchema.VALUE),
                "Property value."),
        /**
         * Optional attribute status indicating whether the property was added, modified, or removed.
         */
        PROPERTY_STATUS_FIELD(ComponentSchema.PROPERTY_STATUS, List.of(ComponentSchema.STATUS),
                "Optional attribute status indicating whether the property was added, modified, or removed.");

        private final String jsonName;
        private final List<String> aliases;
        private final String descriptionText;

        PropertyField(String jsonName, List<String> aliases, String descriptionText) {
            this.jsonName = jsonName;
            this.aliases = aliases;
            this.descriptionText = descriptionText;
        }

        @Override
        public String description() {
            return descriptionText;
        }
    }

    /**
     * The fields of a URIReference:
     * <pre>{@code
     * URIReference ::= SEQUENCE {
     *      uniformResourceIdentifier IA5String (SIZE (1..URIMAX)),
     *      hashAlgorithm AlgorithmIdentifier OPTIONAL,
     *      hashValue BIT STRING OPTIONAL }
     * }</pre>
     */
    @Getter
    public enum UriReferenceField implements JsonSchemaField {
        /**
         * uniformResourceIdentifier.
         */
        UNIFORM_RESOURCE_IDENTIFIER_FIELD(ComponentSchema.UNIFORM_RESOURCE_IDENTIFIER),
        /**
         * hashAlgorithm.
         */
        HASH_ALGORITHM_FIELD(ComponentSchema.HASH_ALGORITHM, List.of(ComponentSchema.HASH_ALG)),
        /**
         * hashValue.
         */
        HASH_VALUE_FIELD(ComponentSchema.HASH_VALUE);

        private final String jsonName;
        private final List<String> aliases;

        UriReferenceField(String jsonName) {
            this(jsonName, List.of());
        }

        UriReferenceField(String jsonName, List<String> aliases) {
            this.jsonName = jsonName;
            this.aliases = aliases;
        }
    }

    /**
     * The forms of a CertificateIdentifier.
     */
    @Getter
    public enum CertificateIdentifierField implements JsonSchemaField {
        /**
         * A hashed certificate identifier.
         */
        HASHED_CERT_IDENTIFIER_FIELD(ComponentSchema.HASHED_CERT_IDENTIFIER,
                List.of(ComponentSchema.ATTRIBUTE_CERT_IDENTIFIER)),
        /**
         * A generic certificate identifier (IssuerSerial).
         */
        GENERIC_CERT_IDENTIFIER_FIELD(ComponentSchema.GENERIC_CERT_IDENTIFIER);

        private final String jsonName;
        private final List<String> aliases;

        CertificateIdentifierField(String jsonName) {
            this(jsonName, List.of());
        }

        CertificateIdentifierField(String jsonName, List<String> aliases) {
            this.jsonName = jsonName;
            this.aliases = aliases;
        }
    }

    /**
     * The fields of a HashedCertificateIdentifier.
     */
    @Getter
    public enum HashedCertificateField implements JsonSchemaField {
        /**
         * hashAlgorithm.
         */
        HASH_ALGORITHM_FIELD(ComponentSchema.HASH_ALGORITHM, List.of(ComponentSchema.HASH_ALG)),
        /**
         * hashOverSignatureValue.
         */
        HASH_FIELD(ComponentSchema.HASH, List.of(ComponentSchema.HASH_OVER_SIGNATURE_VALUE, ComponentSchema.HASH_VALUE));

        private final String jsonName;
        private final List<String> aliases;

        HashedCertificateField(String jsonName) {
            this(jsonName, List.of());
        }

        HashedCertificateField(String jsonName, List<String> aliases) {
            this.jsonName = jsonName;
            this.aliases = aliases;
        }
    }

    /**
     * The fields of an IssuerSerial.
     */
    @Getter
    public enum IssuerSerialField implements JsonSchemaField {
        /**
         * issuer.
         */
        ISSUER_FIELD(ComponentSchema.ISSUER),
        /**
         * serial.
         */
        SERIAL_FIELD(ComponentSchema.SERIAL);

        private final String jsonName;

        IssuerSerialField(String jsonName) {
            this.jsonName = jsonName;
        }
    }
}

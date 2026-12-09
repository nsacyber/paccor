package paccor.tcg.credential;

import com.fasterxml.jackson.annotation.JsonAlias;
import com.fasterxml.jackson.annotation.JsonFormat;
import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import java.util.List;
import paccor.json.schema.ComponentSchema;
import lombok.Builder;
import lombok.EqualsAndHashCode;
import lombok.Getter;
import lombok.NonNull;
import lombok.Singular;
import lombok.extern.jackson.Jacksonized;
import org.bouncycastle.asn1.ASN1Boolean;
import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1Object;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.ASN1TaggedObject;
import org.bouncycastle.asn1.ASN1UTF8String;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.DERTaggedObject;

/**
 * <pre>{@code
 * ComponentIdentifier ::= SEQUENCE {
 *      componentClass ComponentClass,
 *      componentManufacturer UTF8String (SIZE (1..STRMAX)),
 *      componentModel UTF8String (SIZE (1..STRMAX)),
 *      componentSerial [0] IMPLICIT UTF8String (SIZE (1..STRMAX)) OPTIONAL,
 *      componentRevision [1] IMPLICIT UTF8String (SIZE (1..STRMAX)) OPTIONAL,
 *      componentManufacturerId [2] IMPLICIT PrivateEnterpriseNumber OPTIONAL,
 *      fieldReplaceable [3] IMPLICIT BOOLEAN OPTIONAL,
 *      componentAddresses [4] IMPLICIT SEQUENCE(SIZE(1..MAX)) OF ComponentAddress OPTIONAL,
 *      componentPlatformCert [5] IMPLICIT CertificateIdentifier OPTIONAL,
 *      componentPlatformCertUri [6] IMPLICIT URIReference OPTIONAL,
 *      status [7] IMPLICIT AttributeStatus OPTIONAL }
 * }</pre>
 */
@Builder(toBuilder = true)
@EqualsAndHashCode(callSuper = false)
@Getter
@Jacksonized
@JsonFormat(with = JsonFormat.Feature.ACCEPT_CASE_INSENSITIVE_PROPERTIES)
@JsonIgnoreProperties(ignoreUnknown = true)
public class ComponentIdentifierV2 extends ASN1Object {
    private static final int MIN_SEQUENCE_SIZE = 3;
    private static final int MAX_SEQUENCE_SIZE = 11;

    @NonNull
    @NotNull
    private final ComponentClass componentClass;
    @JsonProperty(ComponentSchema.MANUFACTURER)
    @JsonAlias(ComponentSchema.COMPONENT_MANUFACTURER)
    @NonNull
    @NotNull
    private final ASN1UTF8String componentManufacturer;
    @JsonProperty(ComponentSchema.MODEL)
    @JsonAlias(ComponentSchema.COMPONENT_MODEL)
    @NonNull
    @NotNull
    private final ASN1UTF8String componentModel;
    @JsonProperty(ComponentSchema.SERIAL)
    @JsonAlias(ComponentSchema.COMPONENT_SERIAL)
    private final ASN1UTF8String componentSerial; // optional, tagged 0
    @JsonProperty(ComponentSchema.REVISION)
    @JsonAlias(ComponentSchema.COMPONENT_REVISION)
    private final ASN1UTF8String componentRevision; // optional, tagged 1
    @JsonProperty(ComponentSchema.MANUFACTURER_ID)
    @JsonAlias(ComponentSchema.COMPONENT_MANUFACTURER_ID)
    private final ASN1ObjectIdentifier componentManufacturerId; // optional, tagged 2
    private final ASN1Boolean fieldReplaceable; // optional, tagged 3
    @JsonProperty(ComponentSchema.ADDRESSES)
    @JsonAlias(ComponentSchema.COMPONENT_ADDRESSES)
    @Singular
    @Size(min = 1)
    private final List<ComponentAddress> componentAddresses; // optional, tagged 4
    @JsonProperty(ComponentSchema.PLATFORM_CERT)
    @JsonAlias(ComponentSchema.COMPONENT_PLATFORM_CERT)
    private final CertificateIdentifier componentPlatformCert; // optional, tagged 5
    @JsonProperty(ComponentSchema.PLATFORM_CERT_URI)
    @JsonAlias(ComponentSchema.COMPONENT_PLATFORM_CERT_URI)
    private final URIReference componentPlatformCertUri; // optional, tagged 6
    @JsonProperty(ComponentSchema.STATUS)
    private final AttributeStatus status; // optional, tagged 7

    /**
     * Creates a new ComponentIdentifierV2.
     * @param componentClass the component class
     * @param componentManufacturer the component manufacturer
     * @param componentModel the component model
     * @param componentSerial the component serial; optional, tagged 0
     * @param componentRevision the component revision; optional, tagged 1
     * @param componentManufacturerId the component manufacturer ID; optional, tagged 2
     * @param fieldReplaceable the field replaceable; optional, tagged 3
     * @param componentAddresses the component addresses; optional, tagged 4
     * @param componentPlatformCert the component platform cert; optional, tagged 5
     * @param componentPlatformCertUri the component platform cert URI; optional, tagged 6
     * @param status the status; optional, tagged 7
     */
    public ComponentIdentifierV2(
            @NonNull ComponentClass componentClass,
            @NonNull ASN1UTF8String componentManufacturer,
            @NonNull ASN1UTF8String componentModel,
            ASN1UTF8String componentSerial,
            ASN1UTF8String componentRevision,
            ASN1ObjectIdentifier componentManufacturerId,
            ASN1Boolean fieldReplaceable,
            List<ComponentAddress> componentAddresses,
            CertificateIdentifier componentPlatformCert,
            URIReference componentPlatformCertUri,
            AttributeStatus status) {
        this.componentClass = componentClass;
        this.componentManufacturer = componentManufacturer;
        this.componentModel = componentModel;
        this.componentSerial = componentSerial;
        this.componentRevision = componentRevision;
        this.componentManufacturerId = componentManufacturerId;
        this.fieldReplaceable = fieldReplaceable;
        this.componentAddresses = componentAddresses;
        this.componentPlatformCert = componentPlatformCert;
        this.componentPlatformCertUri = componentPlatformCertUri;
        this.status = status;
    }

    /**
     * Creates a new ComponentIdentifierV2 with no fields set. Use {@code builder()} to make one with values.
     */
    public ComponentIdentifierV2() {
        this.componentClass = null;
        this.componentManufacturer = null;
        this.componentModel = null;
        this.componentSerial = null;
        this.componentRevision = null;
        this.componentManufacturerId = null;
        this.fieldReplaceable = null;
        this.componentAddresses = null;
        this.componentPlatformCert = null;
        this.componentPlatformCertUri = null;
        this.status = null;
    }

    /**
     * Attempts to cast the provided object.
     * If the object is an ASN1Sequence, the object is parsed by fromASN1Sequence.
     * @param obj the object to parse
     * @return ComponentIdentifierV2
     */
    public static ComponentIdentifierV2 getInstance(Object obj) {
        if (obj == null || obj instanceof ComponentIdentifierV2) {
            return (ComponentIdentifierV2) obj;
        }
        if (obj instanceof ASN1Sequence || obj instanceof ASN1TaggedObject) {
            return fromASN1Sequence(ASN1Utils.getSequence(obj));
        }
        throw new IllegalArgumentException("Illegal argument in getInstance: " + obj.getClass().getName());
    }

    /**
     * Attempts to parse the given ASN1Sequence.
     * @param seq An ASN1Sequence
     * @return ComponentIdentifierV2
     */
    public static ComponentIdentifierV2 fromASN1Sequence(@NonNull ASN1Sequence seq) {
        Definitions.warnOnExtraElements(seq, ComponentIdentifierV2.MAX_SEQUENCE_SIZE, ComponentIdentifierV2.class);
        if (seq.size() < ComponentIdentifierV2.MIN_SEQUENCE_SIZE) {
            throw new IllegalArgumentException("Bad sequence size: " + seq.size());
        }

        List<ASN1Object> untaggedElements = ASN1Utils.requireUntagged(seq, MIN_SEQUENCE_SIZE);

        ComponentIdentifierV2.ComponentIdentifierV2Builder builder = ComponentIdentifierV2.builder()
                .componentClass(ComponentClass.getInstance(untaggedElements.get(0)))
                .componentManufacturer(ASN1UTF8String.getInstance(untaggedElements.get(1)))
                .componentModel(ASN1UTF8String.getInstance(untaggedElements.get(2)));

        ASN1Utils.parseTaggedElements(seq).forEach((key, value) -> {
            switch (key) {
                case 0 -> builder.componentSerial(ASN1Utils.getUTF8String(value));
                case 1 -> builder.componentRevision(ASN1Utils.getUTF8String(value));
                case 2 -> builder.componentManufacturerId(ASN1Utils.getOID(value));
                case 3 -> builder.fieldReplaceable(ASN1Utils.getBoolean(value));
                case 4 -> builder.componentAddressesFromTaggedSequence(value);
                case 5 -> builder.componentPlatformCert(CertificateIdentifier.getInstance(value));
                case 6 -> builder.componentPlatformCertUri(URIReference.getInstance(value));
                case 7 -> builder.status(AttributeStatus.getInstance(value));
                default -> {}
            }
        });

        return builder.build();
    }

    /**
     * @return This object as an ASN1Sequence
     */
    public ASN1Primitive toASN1Primitive() {
        ASN1EncodableVector vec = new ASN1EncodableVector();
        vec.add(this.componentClass);
        vec.add(this.componentManufacturer);
        vec.add(this.componentModel);
        if (this.componentSerial != null) {
            vec.add(new DERTaggedObject(false, 0, this.componentSerial));
        }
        if (this.componentRevision != null) {
            vec.add(new DERTaggedObject(false, 1, this.componentRevision));
        }
        if (this.componentManufacturerId != null) {
            vec.add(new DERTaggedObject(false, 2, this.componentManufacturerId));
        }
        if (this.fieldReplaceable != null) {
            vec.add(new DERTaggedObject(false, 3, this.fieldReplaceable));
        }
        if (this.componentAddresses != null && !this.componentAddresses.isEmpty()) {
            vec.add(new DERTaggedObject(false, 4, new DERSequence(ASN1Utils.toASN1EncodableVector(this.componentAddresses))));
        }
        if (this.componentPlatformCert != null) {
            vec.add(new DERTaggedObject(false, 5, this.componentPlatformCert));
        }
        if (this.componentPlatformCertUri != null) {
            vec.add(new DERTaggedObject(false, 6, this.componentPlatformCertUri));
        }
        if (this.status != null) {
            vec.add(new DERTaggedObject(false, 7, this.status));
        }
        return new DERSequence(vec);
    }

    /**
     * The rest of this builder is generated by lombok Builder annotation
     */
    public static class ComponentIdentifierV2Builder {

        /**
         * Creates an empty builder. Start with {@code ComponentIdentifierV2.builder()}.
         */
        ComponentIdentifierV2Builder() {
        }

        /**
         * Reads the tagged componentAddresses field and adds each ComponentAddress to the builder.
         * @param tagged ASN1TaggedObject
         */
        public final void componentAddressesFromTaggedSequence(@NonNull ASN1TaggedObject tagged) {
            ASN1Utils.decodeSequenceOf(tagged, ComponentAddress::getInstance, "ComponentIdentifierV2 componentAddresses")
                    .forEach(this::componentAddress);
        }
    }
}

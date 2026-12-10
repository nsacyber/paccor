package paccor.cert;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.stream.Stream;
import lombok.extern.java.Log;
import org.bouncycastle.asn1.x500.AttributeTypeAndValue;
import paccor.json.schema.SubjectAlternativeNameSchema;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.ASN1TaggedObject;
import org.bouncycastle.asn1.ASN1UTF8String;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.DERTaggedObject;
import org.bouncycastle.asn1.x500.RDN;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import paccor.tcg.credential.ASN1Utils;
import paccor.tcg.credential.EnumWithStringValue;
import paccor.tcg.credential.ManufacturerId;
import paccor.tcg.credential.PENTrait;
import paccor.tcg.credential.TCGObjectIdentifier;
import paccor.tcg.credential.Trait;
import paccor.tcg.credential.TraitCollection;
import paccor.tcg.credential.TraitMap;
import paccor.tcg.credential.UTF8StringTrait;

/**
 * Builds and reads the platform identifiers in a platform certificate's subject alternative name. Profile 1.x
 * certificates carry them as directoryName attributes (platformManufacturerStr, platformModel, platformVersion,
 * platformSerial, platformManufacturerId); profile 2.0 certificates carry them as an otherName of type
 * tcg-at-platformIdentifier holding a TraitMap.
 */
@Log
public final class SubjectAlternativeNameHelper {
    private SubjectAlternativeNameHelper() {}

    /**
     * Starts a subject alternative name.
     * @return a new builder
     */
    public static Builder builder() {
        return new Builder();
    }

    /**
     * The subject alternative name of a profile 1.x certificate.
     * @param traits the platform traits
     * @return a directoryName with the platform fields, or null if there are none
     */
    public static GeneralNames buildLegacy(TraitMap traits) {
        return builder().platformTraits(traits).buildLegacy();
    }

    /**
     * The subject alternative name of a profile 2.0 certificate.
     * @param traits the platform traits
     * @return an otherName holding the traits, or null if the required traits are missing
     */
    public static GeneralNames buildPlatformIdentifier(TraitMap traits) {
        return builder().platformTraits(traits).buildPlatformIdentifier();
    }

    /**
     * Reads the platform traits from a subject alternative name, in the form the specification version expects first
     * and the other form if that finds nothing.
     * @param san the subject alternative name, possibly null
     * @param certSpec the certificate's specification version
     * @return the platform traits, or null if there are none
     */
    public static TraitMap extractPlatformTraits(GeneralNames san, CertSpecVersion certSpec) {
        if (san == null || san.getNames() == null) {
            return null;
        }
        TraitMap traits = certSpec == CertSpecVersion.V2_0 ? readOtherNameTraits(san) : convertRdnToTraits(san);
        if (traits == null || traits.isEmpty()) {
            traits = convertRdnToTraits(san);
        }
        if (traits == null || traits.isEmpty()) {
            traits = readOtherNameTraits(san);
        }
        return traits == null || traits.isEmpty() ? null : traits;
    }

    private static TraitMap convertRdnToTraits(GeneralNames san) {
        Map<SubjectAlternativeNameSchema.PlatformField, ASN1Encodable> values =
                new EnumMap<>(SubjectAlternativeNameSchema.PlatformField.class);
        Arrays.stream(san.getNames())
                .filter(generalName -> generalName.getTagNo() == GeneralName.directoryName)
                .flatMap(generalName -> Arrays.stream(X500Name.getInstance(generalName.getName()).getRDNs()))
                .filter(Objects::nonNull)
                .flatMap(rdn -> Arrays.stream(rdn.getTypesAndValues()))
                .forEach(atv -> platformField(atv).ifPresent(field -> values.putIfAbsent(field, atv.getValue())));
        TraitMap.TraitMapBuilder builder = TraitMap.builder();
        Stream.of(
                        SubjectAlternativeNameSchema.PlatformField.PLATFORM_MANUFACTURER_FIELD,
                        SubjectAlternativeNameSchema.PlatformField.PLATFORM_MODEL_FIELD,
                        SubjectAlternativeNameSchema.PlatformField.PLATFORM_SERIAL_FIELD,
                        SubjectAlternativeNameSchema.PlatformField.PLATFORM_VERSION_FIELD,
                        SubjectAlternativeNameSchema.PlatformField.PLATFORM_MANUFACTURER_ID_FIELD)
                .forEach(field -> Optional.ofNullable(values.get(field))
                        .flatMap(value -> traitFromAsn1Value(value, field))
                        .ifPresent(builder::trait));
        return builder.build();
    }

    /**
     * The platform field of a directoryName attribute.
     * @param atv directoryName attribute
     * @return the platform field the attribute type represents, or empty for any other attribute type
     */
    public static Optional<SubjectAlternativeNameSchema.PlatformField> platformField(AttributeTypeAndValue atv) {
        Optional<SubjectAlternativeNameSchema.PlatformField> field = Optional.ofNullable(atv)
                .map(AttributeTypeAndValue::getType)
                .flatMap(type -> EnumWithStringValue.findValue(type.getId(), SubjectAlternativeNameSchema.PlatformField.class));
        if (field.isEmpty() && atv != null) {
            log.fine(() -> "Ignoring directoryName attribute that is not a platform field: " + atv.getType().getId());
        }
        return field;
    }

    private static TraitMap readOtherNameTraits(GeneralNames san) {
        return Arrays.stream(san.getNames())
                .filter(generalName -> generalName.getTagNo() == GeneralName.otherName)
                .findFirst()
                .map(generalName -> ASN1Sequence.getInstance(generalName.getName()))
                .filter(otherName -> otherName.size() == 2)
                .filter(otherName -> TCGObjectIdentifier.tcgAtPlatformIdentifier.equals(ASN1Utils.getOID(otherName.getObjectAt(0))))
                .map(otherName -> ASN1TaggedObject.getInstance(otherName.getObjectAt(1)))
                .map(tagged -> TraitMap.getInstance(tagged.getBaseObject()))
                .orElse(null);
    }

    private static Optional<Trait<?, ?>> traitFromAsn1Value(ASN1Encodable value, SubjectAlternativeNameSchema.PlatformField field) {
        try {
            return Optional.of(switch (field) {
                case PLATFORM_MANUFACTURER_ID_FIELD -> PENTrait.builder()
                        .traitCategory(field.getTraitCategoryOid())
                        .traitValue(ManufacturerId.getInstance(value).getManufacturerIdentifier())
                        .build();
                case PLATFORM_MANUFACTURER_FIELD, PLATFORM_MODEL_FIELD, PLATFORM_SERIAL_FIELD, PLATFORM_VERSION_FIELD ->
                        UTF8StringTrait.builder()
                                .traitCategory(field.getTraitCategoryOid())
                                .traitValue(ASN1Utils.getUTF8String(value))
                                .build();
            });
        } catch (RuntimeException e) {
            log.fine(() -> "Ignoring malformed " + field.getJsonValue() + " value in the subject alternative name: " + e.getMessage());
            return Optional.empty();
        }
    }

    /**
     * Collects the names and traits for a subject alternative name.
     */
    public static final class Builder {

        /**
         * Creates an empty builder. Start with {@link SubjectAlternativeNameHelper#builder()}.
         */
        private Builder() {
        }

        private final List<RDN> names = new ArrayList<>();
        private TraitMap platformTraits = TraitMap.builder().build();

        /**
         * Adds a relative distinguished name to the directoryName.
         * @param name the RDN, ignored if null
         * @return this builder
         */
        public Builder addRdn(RDN name) {
            if (name != null) {
                names.add(name);
            }
            return this;
        }

        /**
         * Adds an attribute to the directoryName.
         * @param oid the attribute type
         * @param name the value; ignored if either is null
         * @return this builder
         */
        public Builder addRdn(ASN1ObjectIdentifier oid, ASN1UTF8String name) {
            if (oid != null && name != null) {
                addRdn(new RDN(oid, name));
            }
            return this;
        }

        /**
         * Adds the platformManufacturerId attribute to the directoryName.
         * @param oid the attribute type
         * @param name the manufacturer's identifier; ignored if either is null
         * @return this builder
         */
        public Builder addRdn(ASN1ObjectIdentifier oid, ManufacturerId name) {
            if (oid != null && name != null) {
                addRdn(new RDN(oid, name));
            }
            return this;
        }

        /**
         * Sets the platform traits.
         * @param traits the traits; null for none
         * @return this builder
         */
        public Builder platformTraits(TraitMap traits) {
            this.platformTraits = traits != null ? traits : TraitMap.builder().build();
            return this;
        }

        /**
         * The platform traits.
         * @return the traits; empty if none were set
         */
        public TraitMap platformTraits() {
            return platformTraits;
        }

        /**
         * Builds a profile 1.x subject alternative name: a directoryName from the added RDNs, or from the traits when none
         * were added.
         * @return the names, or null if there is nothing to put in them
         */
        public GeneralNames buildLegacy() {
            convertTraitsToRdn();
            if (names.isEmpty()) {
                return null;
            }
            return new GeneralNames(new GeneralName(new X500Name(names.toArray(RDN[]::new))));
        }

        /**
         * Builds a profile 2.0 subject alternative name: an otherName of type tcg-at-platformIdentifier holding the traits.
         * @return the names, or null if the required traits are missing
         */
        public GeneralNames buildPlatformIdentifier() {
            if (!hasRequiredPlatformTraits(platformTraits)) {
                return null;
            }
            ASN1Sequence otherName = new DERSequence(new ASN1Encodable[] {
                    TCGObjectIdentifier.tcgAtPlatformIdentifier,
                    new DERTaggedObject(true, 0, platformTraits.toASN1Primitive())
            });
            return new GeneralNames(new GeneralName(GeneralName.otherName, otherName));
        }

        private void convertTraitsToRdn() {
            if (!names.isEmpty()) {
                return;
            }
            TraitCollection traits = TraitCollection.from(platformTraits);
            addRdnIfPresent(traits, SubjectAlternativeNameSchema.PlatformField.PLATFORM_MANUFACTURER_FIELD, true);
            addRdnIfPresent(traits, SubjectAlternativeNameSchema.PlatformField.PLATFORM_MODEL_FIELD, true);
            addRdnIfPresent(traits, SubjectAlternativeNameSchema.PlatformField.PLATFORM_VERSION_FIELD, true);
            addRdnIfPresent(traits, SubjectAlternativeNameSchema.PlatformField.PLATFORM_SERIAL_FIELD, true);
            traits.firstStringWithCategory(SubjectAlternativeNameSchema.PlatformField.PLATFORM_MANUFACTURER_ID_FIELD.getTraitCategoryOid())
                    .ifPresent(str -> addRdn(SubjectAlternativeNameSchema.PlatformField.PLATFORM_MANUFACTURER_ID_FIELD.attributeOid(),
                            new ManufacturerId(ASN1Utils.getOID(str))));
        }

        private void addRdnIfPresent(TraitCollection traits, SubjectAlternativeNameSchema.PlatformField field, boolean utf8) {
            traits.firstStringWithCategory(field.getTraitCategoryOid())
                    .ifPresent(str -> addRdn(field.attributeOid(), ASN1Utils.getUTF8String(str)));
        }

        private boolean hasRequiredPlatformTraits(TraitMap traits) {
            TraitCollection flatTraits = TraitCollection.from(traits);
            return flatTraits.containsCategory(TCGObjectIdentifier.tcgTrCatPlatformManufacturer)
                    && flatTraits.containsCategory(TCGObjectIdentifier.tcgTrCatPlatformModel)
                    && flatTraits.containsCategory(TCGObjectIdentifier.tcgTrCatPlatformVersion);
        }
    }
}

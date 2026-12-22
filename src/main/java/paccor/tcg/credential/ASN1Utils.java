package paccor.tcg.credential;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.function.BiFunction;
import java.util.function.Function;
import java.util.logging.Level;
import java.util.stream.Stream;
import lombok.NonNull;
import lombok.extern.java.Log;
import paccor.exception.MalformedCredentialException;
import paccor.normalization.HexNormalizer;
import org.bouncycastle.asn1.ASN1BitString;
import org.bouncycastle.asn1.ASN1Boolean;
import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1Enumerated;
import org.bouncycastle.asn1.ASN1GeneralizedTime;
import org.bouncycastle.asn1.ASN1IA5String;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1Object;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.ASN1PrintableString;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.ASN1String;
import org.bouncycastle.asn1.ASN1TaggedObject;
import org.bouncycastle.asn1.ASN1UTF8String;
import org.bouncycastle.asn1.DERIA5String;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.DERPrintableString;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.DERUTF8String;

/**
 * Common methods to transform ASN1 objects.
 */
@Log
public final class ASN1Utils {

    /**
     * Not instantiated: the class has only static members.
     */
    private ASN1Utils() {
    }

    /**
     * Given a list of ASN1Objects, put all elements into an ASN1 vector.
     * @param list List of ASN1Encodable objects, usually ASN1Objects
     * @return ASN1EncodableVector containing all elements from the list. Empty list if the input list was null.
     * @param <T> Anything that extends or implements ASN1Encodable
     * @param <U> List of T
     */
    public static <T extends ASN1Object, U extends Collection<T>> ASN1EncodableVector toASN1EncodableVector(U list) {
        ASN1EncodableVector vec = new ASN1EncodableVector();

        if (list == null) {
            return vec;
        }

        list.stream()
                .map(obj -> (ASN1Object)obj)
                .forEach(vec::add);
        return vec;
    }

    /**
     * Pull out all ASN1TaggedObjects from the sequence and put them into a map where
     * the keys are tag numbers of ASN1TaggedObjects
     * and the values are the ASN1Object they reference.
     * @param seq ASN1Sequence of any size
     * @return Map of the tagged objects indexed by tag number. Empty map if no tagged objects are found.
     */
    public static Map<Integer, ASN1TaggedObject> parseTaggedElements(ASN1Sequence seq) {
        Map<Integer, ASN1TaggedObject> map = new HashMap<>();

        if (seq == null) {
            return map;
        }

        Arrays.stream(seq.toArray())
                .map(obj -> (ASN1Object)obj)
                .map(opt -> safeGetDefaultElement(opt, null, ASN1TaggedObject::getInstance))
                .filter(Objects::nonNull)
                .forEach(taggedElement -> {
                    if (map.putIfAbsent(taggedElement.getTagNo(), taggedElement) != null) {
                        throw new IllegalArgumentException("Duplicate tagged element [" + taggedElement.getTagNo() + "] in sequence");
                    }
                });

        map.entrySet().removeIf(entry -> Objects.isNull(entry.getValue()));

        return map;
    }

    /**
     * List all untagged elements from the sequence in order. Null elements are not included in the list.
     * @param seq ASN1Sequence
     * @return List of ASN1Objects that are not ASN1TaggedObjects in order
     */
    public static List<ASN1Object> listUntaggedElements(ASN1Sequence seq) {
        List<ASN1Object> list = new ArrayList<>();

        if (seq == null) {
            return list;
        }

        Arrays.stream(seq.toArray())
                .filter(obj -> obj instanceof ASN1Object)
                .map(obj -> (ASN1Object)obj)
                .map(obj -> safeGetDefaultElement(obj, obj, ASN1TaggedObject::getInstance))
                .filter(obj -> !(obj instanceof ASN1TaggedObject))
                .forEach(list::add);

        return list;
    }

    /**
     * List the untagged elements and require at least the requested number.
     *
     * @param seq ASN1Sequence to inspect
     * @param required minimum number of untagged elements
     * @return the untagged elements in sequence order
     * @throws MalformedCredentialException if fewer than {@code required}
     *         untagged elements are present
     */
    public static List<ASN1Object> requireUntagged(ASN1Sequence seq, int required) {
        if (required < 0) {
            throw new IllegalArgumentException("Required element count cannot be negative: " + required);
        }

        List<ASN1Object> elements = listUntaggedElements(seq);
        if (elements.size() < required) {
            throw new MalformedCredentialException(
                    "Not enough untagged elements: required " + required
                            + ", found " + elements.size()
                            + ", sequence size " + (seq == null ? 0 : seq.size()));
        }
        return elements;
    }

    /**
     * Central method to apply the appropriate getInstance method if the object is a tagged object.
     * If the object is not a tagged object, the standard method will be used.
     *
     * @param <T>     The return type
     * @param obj     The object to transform
     * @param decoder The method to transform the object found at the index within the sequence
     */
    private static <T> T tagAware(Object obj,
                                  T defaultAnswer,
                                  @NonNull Function<Object, T> decoder) {
        if (obj == null) {
            return defaultAnswer;
        }
        try {
            return decoder.apply(obj);
        } catch (Exception ignored) {
            log.log(Level.FINE, "tagAware decoding of obj failed, but allowing to continue.");
        }

        return defaultAnswer;
    }

    /**
     * Attempt to transform the ASN1Object at the requested position within the ASN1Sequence into T using the method supplied.
     *
     * @param <T>            The return type
     * @param seq            If null, the default answer will be returned
     * @param zeroBasedIndex If this is out of bounds of the seq, the default answer will be returned
     * @param defaultAnswer  Can be null if the default answer is null
     * @param decoder        The method to transform the object found at the index within the sequence
     * @return The transformed object
     */
    public static <T> T safeGetDefaultElementFromSequence(ASN1Sequence seq, int zeroBasedIndex, T defaultAnswer, @NonNull Function<Object, T> decoder) {
        T result = defaultAnswer;
        if (seq != null && seq.size() > zeroBasedIndex && 0 < seq.size() && seq.getObjectAt(zeroBasedIndex) instanceof ASN1Object obj) {
            result = tagAware(obj, defaultAnswer, decoder);
        }
        return result;
    }

    /**
     * Attempt to transform the ASN1Object into T using the method supplied.
     *
     * @param <T>           The return type
     * @param obj           ASN1Object
     * @param defaultAnswer Can be null if the default answer is null
     * @param decoder       The method to transform the object found at the index within the sequence
     * @return The transformed object
     */
    public static <T> T safeGetDefaultElement(ASN1Object obj, T defaultAnswer, @NonNull Function<Object, T> decoder) {
        return tagAware(obj, defaultAnswer, decoder);
    }

    /**
     * Look for the first element, within the supplied range of the ASN1Sequence, that can be transformed into T using the method supplied.
     * If no qualified elements are found, the default answer will be returned.
     *
     * @param <T>                 The return type
     * @param seq                 If null, the default answer will be returned
     * @param zeroBasedStartIndex If this is out of bounds of the seq, the default answer will be returned
     * @param zeroBasedMaxIndex   If this is out of bounds of the seq, the default answer will be returned
     * @param defaultAnswer       Can be null if the default answer is null
     * @param decoder             The method to transform the object found at the index within the sequence
     * @return The transformed object
     */
    public static <T> T safeGetFirstInstanceFromSequenceGivenRange(ASN1Sequence seq, int zeroBasedStartIndex, int zeroBasedMaxIndex, T defaultAnswer, @NonNull Function<Object, T> decoder) {
        T result = defaultAnswer;
        if (seq == null) return result;


        for (int i = zeroBasedStartIndex; i <= zeroBasedMaxIndex && i < seq.size(); i++) {
            T temp = safeGetDefaultElementFromSequence(seq, i, null, decoder);

            if (temp != null) {
                result = temp;
                break;
            }
        }

        return result;
    }

    /**
     * Resize the given ASN1OctetString to the given sequenceSize.
     * If the value already meets the requested sequenceSize, or if the value is null, the value will pass through.
     * If sequenceSize is smaller than value size, octets will be truncated from MSB.
     * If sequenceSize is larger than value size, zero bytes will be prepended.
     * @param sequenceSize New size
     * @param value object to resize
     * @return ASN1OctetString of requested size.
     */
    public static ASN1OctetString resizeOctets(int sequenceSize, ASN1OctetString value) {
        return new DEROctetString(resizeOctets(sequenceSize, value == null ? null : value.getOctets()));
    }

    /**
     * Resize the given ASN1OctetString to the given sequenceSize. Shorter values get leading zero octets, and leading
     * zero octets beyond the size are dropped. A value that only fits by dropping a non-zero octet is refused, since
     * truncating it would state a different value.
     * @param sequenceSize the required number of octets
     * @param value the octets
     * @return the octets, exactly sequenceSize long
     * @throws IllegalArgumentException if the value has a non-zero octet beyond sequenceSize
     */
    public static ASN1OctetString resizeOctetsWithoutLoss(int sequenceSize, @NonNull ASN1OctetString value) {
        byte[] octets = value.getOctets();
        int extra = Math.max(0, octets.length - sequenceSize);
        for (int index = 0; index < extra; index++) {
            if (octets[index] != 0) {
                throw new IllegalArgumentException("Octet value " + HexNormalizer.toHexString(octets) + " does not fit in "
                        + sequenceSize + " octets.");
            }
        }
        return resizeOctets(sequenceSize, value);
    }

    /**
     * Resize the given byte array to the given sequenceSize.
     * If the value already meets the requested sequenceSize, or if the value is null, the value will pass through.
     * If sequenceSize is smaller than value size, octets will be truncated from MSB.
     * If sequenceSize is larger than value size, zero bytes will be prepended.
     * @param sequenceSize New size
     * @param value object to resize
     * @return byte array of the requested size.
     */
    public static byte[] resizeOctets(int sequenceSize, byte[] value) {
        // Example: Component class value is 4 bytes long
        byte[] newValue = new byte[sequenceSize];
        Arrays.fill(newValue, (byte)0);

        if (value != null && value.length > 0) {
            // If value is <= 4 octets, prepend with zeroes
            // If value is > 4 octets, save last 4 octets
            System.arraycopy(value, Math.max(0, value.length - sequenceSize), newValue, Math.max(sequenceSize - value.length, 0), Math.min(value.length, sequenceSize));
        }
        return newValue;
    }

    /**
     * Convert the given hex string into a byte array, then resize it to the given sequenceSize.
     * If the value already meets the requested sequenceSize, the value will pass through.
     * If sequenceSize is smaller than value size, octets will be truncated from MSB.
     * If sequenceSize is larger than value size, zero bytes will be prepended.
     * @param sequenceSize New size
     * @param valueHex hex data to read
     * @return ASN1OctetString of requested size.
     */
    public static ASN1OctetString resizeOctets(int sequenceSize, @NonNull String valueHex) {
        BigInteger value = new BigInteger(valueHex, 16);
        return new DEROctetString(resizeOctets(sequenceSize, value.toByteArray()));
    }

    /**
     * Get an ASN1Sequence from the given object.
     * A tagged object is read as EXPLICIT only when it holds a single SEQUENCE. BouncyCastle reports every parsed tag
     * that holds one element as EXPLICIT, but an IMPLICIT tag replaces the SEQUENCE tag of a value with one element
     * present, such as componentPlatformCert [5] IMPLICIT CertificateIdentifier holding only hashedCertIdentifier [0],
     * or a URIReference holding only its uniformResourceIdentifier.
     * @param o Object to convert
     * @return ASN1Sequence instance
     * @throws IllegalArgumentException if the object cannot be converted
     */
    public static ASN1Sequence getSequence(Object o) {
        if (o instanceof ASN1TaggedObject tagged) {
            boolean explicit = tagged.isExplicit()
                    && tagged.getExplicitBaseObject().toASN1Primitive() instanceof ASN1Sequence;
            return ASN1Sequence.getInstance(tagged, explicit);
        }
        return ASN1Sequence.getInstance(o);
    }

    /**
     * Decode a tagged SEQUENCE OF field.
     * Supports IMPLICIT, a one-item IMPLICIT list, and any EXPLICIT list.
     * @param tagged the tagged field
     * @param decoder decodes one item
     * @param field name of the field, used in log messages
     * @return the decoded items
     * @param <T> item type
     */
    public static <T> List<T> decodeSequenceOf(@NonNull ASN1TaggedObject tagged, @NonNull Function<Object, T> decoder, String field) {
        ASN1Sequence content = implicitContent(tagged);
        return decodeExplicitlyWrapped(content, decoder)
                .map(items -> {
                    log.warning(field + " uses EXPLICIT tagging. The specification requires IMPLICIT.");
                    return items;
                })
                .orElseGet(() -> decodeEach(content, decoder));
    }

    private static ASN1Sequence implicitContent(ASN1TaggedObject tagged) {
        try {
            return ASN1Sequence.getInstance(tagged, false);
        } catch (IllegalStateException declaredExplicit) {
            // Built in memory as EXPLICIT; present it the way a parsed EXPLICIT encoding reads.
            return new DERSequence(tagged.getExplicitBaseObject());
        }
    }

    private static <T> Optional<List<T>> decodeExplicitlyWrapped(ASN1Sequence content, Function<Object, T> decoder) {
        return Optional.of(content)
                .filter(sequence -> sequence.size() == 1)
                .map(sequence -> sequence.getObjectAt(0))
                .filter(ASN1Sequence.class::isInstance)
                .map(ASN1Sequence.class::cast)
                .flatMap(inner -> tryDecodeEach(inner, decoder));
    }

    private static <T> Optional<List<T>> tryDecodeEach(ASN1Sequence sequence, Function<Object, T> decoder) {
        Definitions.checkCollectionSize(sequence);
        try {
            return Optional.of(decodeEach(sequence, decoder));
        } catch (RuntimeException notAList) {
            return Optional.empty();
        }
    }

    private static <T> List<T> decodeEach(ASN1Sequence sequence, Function<Object, T> decoder) {
        Definitions.checkCollectionSize(sequence);
        return Stream.of(sequence.toArray()).map(decoder).toList();
    }

    /**
     * Test if the object is an ASN1Sequence
     * @param o Object to convert
     * @return True if the object is an ASN1Sequence. Otherwise, false.
     */
    public static boolean isSequence(Object o) {
        try {
            getSequence(o);
        } catch (Exception e) {
            return false;
        }
        return true;
    }

    /**
     * Several BouncyCastle objects have getInstance(Object) and getInstance(ASN1TaggedObject, boolean).
     * This method will reduce complexity to decode using either method.
     * @param o Object to convert
     * @param fromTagged getInstance(ASN1TaggedObject, boolean)
     * @param fromObject getInstance(Object)
     * @return instance
     * @param <T> ASN.1 type
     */
    private static <T> T fromTaggedOrPlain(Object o, BiFunction<ASN1TaggedObject, Boolean, T> fromTagged, Function<Object, T> fromObject) {
        return o instanceof ASN1TaggedObject t ? fromTagged.apply(t, t.isExplicit()) : fromObject.apply(o);
    }

    /**
     * Tries to convert from String, then passes it off to fromTaggedOrPlain.
     * @param o Object to convert
     * @param fromTagged getInstance(ASN1TaggedObject, boolean)
     * @param fromObject getInstance(Object)
     * @return instance
     * @param <T> ASN.1 type
     */
    private static <T> T fromStringOrTaggedOrPlain(Object o, BiFunction<ASN1TaggedObject, Boolean, T> fromTagged, Function<Object, T> fromObject, Function<String, T> fromString) {
        return o instanceof String s ? fromString.apply(s) : fromTaggedOrPlain(o, fromTagged, fromObject);
    }

    /**
     * Get a string or default if null.
     * @param str ASN1String to check
     * @param def Default string
     * @return String value or default
     */
    public static String getStringOrDefault(ASN1String str, String def) {
        return str != null ? str.getString() : def;
    }

    /**
     * Get a string based on an ASN.1 object.
     * @param value ASN.1 value
     * @return readable text, or an empty string for null
     */
    public static String toDisplayString(Object value) {
        return switch (value) {
            case null -> "";
            case ASN1String str -> str.getString();
            case ASN1OctetString octets -> HexNormalizer.toHexString(octets.getOctets());
            case ASN1ObjectIdentifier oid -> OidNames.describe(oid);
            case ASN1Boolean bool -> String.valueOf(bool.isTrue());
            case ASN1Integer integer -> integer.getValue().toString();
            case ASN1Enumerated enumerated -> enumerated.getValue().toString();
            default -> value.toString();
        };
    }

    /**
     * Get a string from the given object.
     * @param o Object to convert
     * @return instance
     * @throws IllegalArgumentException if the object cannot be converted
     */
    public static ASN1UTF8String getUTF8String(Object o) {
        return fromStringOrTaggedOrPlain(o, ASN1UTF8String::getInstance, ASN1UTF8String::getInstance, DERUTF8String::new);
    }

    /**
     * Get a string from the given object.
     * @param o Object to convert
     * @return instance
     * @throws IllegalArgumentException if the object cannot be converted
     */
    public static ASN1IA5String getIA5String(Object o) {
        return fromStringOrTaggedOrPlain(o, ASN1IA5String::getInstance, ASN1IA5String::getInstance, DERIA5String::new);
    }

    /**
     * Get a string from the given object.
     * @param o Object to convert
     * @return instance
     * @throws IllegalArgumentException if the object cannot be converted
     */
    public static ASN1PrintableString getPrintableString(Object o) {
        return fromStringOrTaggedOrPlain(o, ASN1PrintableString::getInstance, ASN1PrintableString::getInstance, DERPrintableString::new);
    }

    /**
     * Get a date object from the given object.
     * @param o Object to convert
     * @return instance
     * @throws IllegalArgumentException if the object cannot be converted
     */
    public static ASN1GeneralizedTime getGeneralizedTime(Object o) {
        return fromTaggedOrPlain(o, ASN1GeneralizedTime::getInstance, ASN1GeneralizedTime::getInstance);
    }

    /**
     * Get an OID from the given object.
     * @param o Object to convert
     * @return instance
     * @throws IllegalArgumentException if the object cannot be converted
     */
    public static ASN1ObjectIdentifier getOID(Object o) {
        return fromStringOrTaggedOrPlain(o, ASN1ObjectIdentifier::getInstance, ASN1ObjectIdentifier::getInstance, ASN1ObjectIdentifier::new);
    }

    /**
     * Get an ASN1Boolean from the primitive. Complements getBoolean(Object).
     * @param b primitive boolean
     * @return instance
     */
    public static ASN1Boolean getBoolean(boolean b) {
        return ASN1Boolean.getInstance(b);
    }

    /**
     * Get an ASN1Boolean from the given object.
     * @param o Object to convert
     * @return instance
     * @throws IllegalArgumentException if the object cannot be converted
     */
    public static ASN1Boolean getBoolean(Object o) {
        return fromTaggedOrPlain(o, ASN1Boolean::getInstance, ASN1Boolean::getInstance);
    }

    /**
     * Get an ASN1BitString from the given object.
     * @param o Object to convert
     * @return instance
     * @throws IllegalArgumentException if the object cannot be converted
     */
    public static ASN1BitString getBitString(Object o) {
        return fromTaggedOrPlain(o, ASN1BitString::getInstance, ASN1BitString::getInstance);
    }

    /**
     * Get an ASN1Enumerated from the given object.
     * @param o Object to convert
     * @return instance
     * @throws IllegalArgumentException if the object cannot be converted
     */
    public static ASN1Enumerated getEnumerated(Object o) {
        return fromTaggedOrPlain(o, ASN1Enumerated::getInstance, ASN1Enumerated::getInstance);
    }

    /**
     * Get an ASN1Integer from the given object.
     * @param o Object to convert
     * @return instance
     * @throws IllegalArgumentException if the object cannot be converted
     */
    public static ASN1Integer getInteger(Object o) {
        return o instanceof Integer i
                ? new ASN1Integer(i)
                : fromTaggedOrPlain(o, ASN1Integer::getInstance, ASN1Integer::getInstance);
    }

    /**
     * Get an octet string from the given object.
     * @param o Object to convert
     * @return instance
     * @throws IllegalArgumentException if the object cannot be converted
     */
    public static ASN1OctetString getOctetString(Object o) {
        return fromTaggedOrPlain(o, ASN1OctetString::getInstance, ASN1OctetString::getInstance);
    }
}

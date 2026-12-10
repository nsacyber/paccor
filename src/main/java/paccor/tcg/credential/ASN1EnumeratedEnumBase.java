package paccor.tcg.credential;

import java.util.List;
import java.util.function.Function;
import lombok.EqualsAndHashCode;
import lombok.NonNull;
import org.bouncycastle.asn1.ASN1Enumerated;
import org.bouncycastle.asn1.ASN1Primitive;

/**
 * Abstract base class for enums mapped to ASN1Enumerated.
 * @param <T> Java enum type that implements EnumWithValue.
 */
@EqualsAndHashCode(callSuper = true)
public abstract class ASN1EnumeratedEnumBase<T extends Enum<T> & EnumWithIntegerValue> extends ASN1EnumBase<T> {
    /**
     * New instance from int value and enum class.
     * @param value int
     * @param enumType Java enum type that implements EnumWithValue.
     */
    public ASN1EnumeratedEnumBase(int value, @NonNull Class<T> enumType) {
        super(value, enumType);
    }

    @Override
    public ASN1Primitive toASN1Primitive() {
        return new ASN1Enumerated(getValue());
    }

    /**
     * Conversion between int value and ASN1Enumerated.
     * @param enumType Java enum type that implements EnumWithValue.
     * @param method constructor
     * @param jsonAliases JSON property names the value may be given under in an object
     * @return Factory
     * @param <T> Java enum type that implements EnumWithValue.
     * @param <U> Subclass
     */
    public static <T extends Enum<T> & EnumWithIntegerValue, U extends ASN1EnumeratedEnumBase<T>> Factory<T, U> factory(
            @NonNull Class<T> enumType, @NonNull Function<Integer, U> method, String... jsonAliases) {
        return new Factory<>() {
            @Override
            public U create(int value) {
                return method.apply(value);
            }

            @Override
            public U create(@NonNull T value) {
                return create(value.getValue());
            }

            @Override
            public Class<T> getEnumType() {
                return enumType;
            }

            @Override
            public int fromASN1(@NonNull ASN1Primitive asn1Primitive) {
                return ASN1Utils.getEnumerated(asn1Primitive).intValueExact();
            }

            @Override
            public List<String> getJsonAliases() {
                return jsonAliases != null ? List.of(jsonAliases) : List.of();
            }
        };
    }
}

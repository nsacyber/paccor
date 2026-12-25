package paccor.normalization.pci;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.function.Function;
import java.util.regex.Pattern;
import paccor.normalization.HexNormalizer;
import paccor.normalization.registry.Registries;

/**
 * Parser for the pci.ids database of the PCI ID Repository. Supports vendor, device, subsystem and device class name
 * lookups. The device classes follow the vendors.
 * A registry may fall back to another, such as an older copy, for IDs it does not have; see {@link Registries}.
 */
public final class PciIdsRegistry {
    private static final Pattern VENDOR_ID_PATTERN = Pattern.compile("^(0[xX])?[0-9A-Fa-f]{4}$");

    private static final int CLASS_CODE_DIGITS = 6;

    private static final String CLASS_PREFIX = "C ";

    private static final int CLASS_ID_LENGTH = 2;

    private final Map<String,String> vendorIdByNameKey;
    private final Map<String,String> vendorNameById;
    // deviceIdByVendorIdAndNameKey: key = vendorId + "\u0000" + nameKey
    private final Map<String,String> deviceIdByVendorAndNameKey;
    // deviceNameById: key = vendorId + "\u0000" + deviceId
    private final Map<String,String> deviceNameById;
    // subsystemNameById: key = vendorId + "\u0000" + deviceId + "\u0000" + subsysVendorId + "\u0000" + subsysDeviceId
    private final Map<String,String> subsystemNameById;
    // classNameById: key = class, class + subclass, or class + subclass + programming interface, two digits each
    private final Map<String,String> classNameById;
    private final PciIdsRegistry fallback;

    private PciIdsRegistry() {
        this(new HashMap<>(), new HashMap<>(), new HashMap<>(), new HashMap<>(), new HashMap<>(), new HashMap<>(), null);
    }

    private PciIdsRegistry(Map<String, String> vendorIdByNameKey, Map<String, String> vendorNameById,
                           Map<String, String> deviceIdByVendorAndNameKey, Map<String, String> deviceNameById,
                           Map<String, String> subsystemNameById, Map<String, String> classNameById,
                           PciIdsRegistry fallback) {
        this.vendorIdByNameKey = vendorIdByNameKey;
        this.vendorNameById = vendorNameById;
        this.deviceIdByVendorAndNameKey = deviceIdByVendorAndNameKey;
        this.deviceNameById = deviceNameById;
        this.subsystemNameById = subsystemNameById;
        this.classNameById = classNameById;
        this.fallback = fallback;
    }

    private static final class ParseState {
        private String currentVendorId;
        private String currentDeviceId;
        private String currentClassId;
        private String currentSubclassId;
        private boolean inClasses;
    }

    /**
     * The shared registry: the pci.ids of {@link Registries#get()}, which reads the file named by the
     * {@code PCI_IDS_PATH} system property, then the system's copy, then the copy bundled with paccor.
     * @return the registry
     */
    public static PciIdsRegistry get() {
        return Registries.get().pciIds();
    }

    /**
     * A registry with no IDs.
     * @return an empty registry
     */
    public static PciIdsRegistry empty() {
        return new PciIdsRegistry();
    }

    /**
     * Additional registry for IDs and names this one does not have.
     * @param fallback the other registry
     * @return the combined registry
     */
    public PciIdsRegistry withFallback(PciIdsRegistry fallback) {
        return new PciIdsRegistry(vendorIdByNameKey, vendorNameById, deviceIdByVendorAndNameKey, deviceNameById,
                subsystemNameById, classNameById, fallback);
    }

    /**
     * Parses a pci.ids file: vendors, their devices, and the devices' subsystems, then the device classes, their
     * subclasses and programming interfaces.
     * @param in the file's content, read as UTF-8
     * @return the registry
     * @throws IOException if the content cannot be read
     */
    public static PciIdsRegistry parse(InputStream in) throws IOException {
        PciIdsRegistry db = new PciIdsRegistry();
        ParseState state = new ParseState();
        try (BufferedReader br = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8))) {
            String line;
            while ((line = br.readLine()) != null) {
                if (line.isEmpty() || line.startsWith("#")) {
                    continue;
                }
                if (line.startsWith(CLASS_PREFIX)) {
                    state.inClasses = true;
                }
                if (state.inClasses) {
                    parseClassEntry(db, state, line);
                } else {
                    parseEntry(db, state, line);
                }
            }
        }
        return db;
    }

    private static void parseEntry(PciIdsRegistry db, ParseState state, String line) {
        if (line.charAt(0) != '\t') {
            parseVendorLine(db, state, line);
            return;
        }
        if (line.startsWith("\t\t")) {
            parseSubsystemLine(db, state, line);
            return;
        }
        parseDeviceLine(db, state, line);
    }

    private static void parseClassEntry(PciIdsRegistry db, ParseState state, String line) {
        if (line.startsWith(CLASS_PREFIX)) {
            String rest = line.substring(CLASS_PREFIX.length()).trim();
            state.currentClassId = classId(rest);
            state.currentSubclassId = null;
            if (state.currentClassId != null) {
                db.classNameById.put(state.currentClassId, nameAfterPrefix(rest, state.currentClassId));
            }
        } else if (line.startsWith("\t\t")) {
            String id = classId(line.trim());
            if (id != null && state.currentClassId != null && state.currentSubclassId != null) {
                db.classNameById.put(state.currentClassId + state.currentSubclassId + id,
                        nameAfterPrefix(line.trim(), id));
            }
        } else if (line.startsWith("\t")) {
            state.currentSubclassId = classId(line.trim());
            if (state.currentSubclassId != null && state.currentClassId != null) {
                db.classNameById.put(state.currentClassId + state.currentSubclassId,
                        nameAfterPrefix(line.trim(), state.currentSubclassId));
            }
        } else {
            // A line outside the device classes. Could be another list that follows them
            state.currentClassId = null;
            state.currentSubclassId = null;
        }
    }

    private static String classId(String text) {
        String id = HexNormalizer.leadingHexDigits(text);
        return id.length() != CLASS_ID_LENGTH ? null : id.toLowerCase(Locale.ROOT);
    }

    private static void parseVendorLine(PciIdsRegistry db, ParseState state, String line) {
        String id = HexNormalizer.leadingHexDigits(line.trim());
        if (id.length() != 4) {
            state.currentVendorId = null;
            state.currentDeviceId = null;
            return;
        }

        state.currentVendorId = id.toLowerCase(Locale.ROOT);
        state.currentDeviceId = null;
        String name = nameAfterPrefix(line, id);
        String key = normalizeNameKey(name);
        if (!key.isEmpty()) {
            db.vendorIdByNameKey.putIfAbsent(key, state.currentVendorId);
        }
        db.vendorNameById.put(state.currentVendorId, name);
    }

    private static void parseSubsystemLine(PciIdsRegistry db, ParseState state, String line) {
        if (state.currentVendorId == null || state.currentDeviceId == null) {
            return;
        }
        String[] parts = line.trim().split("\\s+", 3);
        if (parts.length < 2) {
            return;
        }

        String subsysVendorId = parts[0].toLowerCase(Locale.ROOT);
        String subsysDeviceId = parts[1].toLowerCase(Locale.ROOT);
        String subsysName = parts.length > 2 ? parts[2] : "";
        String subsysKey = subsystemKey(
                state.currentVendorId,
                state.currentDeviceId,
                subsysVendorId,
                subsysDeviceId);
        db.subsystemNameById.put(subsysKey, subsysName);
    }

    private static void parseDeviceLine(PciIdsRegistry db, ParseState state, String line) {
        if (state.currentVendorId == null) {
            return;
        }
        String trimmed = line.trim();
        String devId = HexNormalizer.leadingHexDigits(trimmed);
        if (devId.length() != 4) {
            state.currentDeviceId = null;
            return;
        }

        state.currentDeviceId = devId.toLowerCase(Locale.ROOT);
        String name = nameAfterPrefix(trimmed, devId);
        String key = key(state.currentVendorId, normalizeNameKey(name));
        db.deviceIdByVendorAndNameKey.putIfAbsent(key, state.currentDeviceId);
        db.deviceNameById.put(key(state.currentVendorId, state.currentDeviceId), name);
    }

    private static String nameAfterPrefix(String line, String prefix) {
        return line.substring(line.indexOf(prefix) + prefix.length()).trim();
    }

    /**
     * The key names are compared by: lowercase, with everything but letters and digits removed.
     * @param s a vendor or device name, possibly null
     * @return the key; empty for null
     */
    public static String normalizeNameKey(String s) {
        String t = s == null ? "" : s.toLowerCase(Locale.ROOT).trim();
        t = t.replaceAll("[^a-z0-9]+", "");
        return t;
    }

    private static String key(String vendorId, String nameKey) { return vendorId + "\u0000" + nameKey; }

    private static String subsystemKey(String vendorId, String deviceId, String subsysVendorId, String subsysDeviceId) {
        return vendorId + "\u0000" + deviceId + "\u0000" + subsysVendorId + "\u0000" + subsysDeviceId;
    }

    private <T> Optional<T> lookup(Function<PciIdsRegistry, Optional<T>> own) {
        return own.apply(this).or(() -> Optional.ofNullable(fallback).flatMap(next -> next.lookup(own)));
    }

    /**
     * Looks up a vendor ID by name.
     * @param name vendor name, compared by {@link #normalizeNameKey(String)}
     * @return the vendor ID in lowercase hex, if the name is known
     */
    public Optional<String> vendorIdFromName(String name) {
        String key = normalizeNameKey(name);
        return lookup(db -> Optional.ofNullable(db.vendorIdByNameKey.get(key)));
    }

    /**
     * Reads a vendor given either as an ID or as a name.
     * @param token a four-digit hex vendor ID or a vendor name
     * @return the vendor ID in lowercase hex, if the token is an ID or a known name
     */
    public Optional<String> canonicalVendorId(String token) {
        if (token == null || token.isBlank()) {
            return Optional.empty();
        }
        String trimmed = token.trim();
        if (VENDOR_ID_PATTERN.matcher(trimmed).matches()) {
            return Optional.of(HexNormalizer.normalize(trimmed, 2));
        }
        return vendorIdFromName(trimmed).map(id -> HexNormalizer.normalize(id, 2));
    }

    /**
     * Looks up a device ID by its vendor and name.
     * @param vendorId the vendor ID in hex
     * @param name the device name, compared by {@link #normalizeNameKey(String)}
     * @return the device ID in lowercase hex, if the name is known for the vendor
     */
    public Optional<String> deviceIdFromVendorAndName(String vendorId, String name) {
        if (vendorId == null) return Optional.empty();
        String deviceKey = key(vendorId.toLowerCase(Locale.ROOT), normalizeNameKey(name));
        return lookup(db -> Optional.ofNullable(db.deviceIdByVendorAndNameKey.get(deviceKey)));
    }

    /**
     * Looks up a vendor's name.
     * @param id the vendor ID in hex
     * @return the vendor's name, if the ID is known
     */
    public Optional<String> vendorName(String id) {
        if (id == null) return Optional.empty();
        String vendorKey = id.toLowerCase(Locale.ROOT);
        return lookup(db -> Optional.ofNullable(db.vendorNameById.get(vendorKey)));
    }

    /**
     * Looks up a device's name.
     * @param vendorId the vendor ID in hex
     * @param deviceId the device ID in hex
     * @return the device's name, if the IDs are known
     */
    public Optional<String> deviceName(String vendorId, String deviceId) {
        if (vendorId == null || deviceId == null) return Optional.empty();
        String deviceKey = key(vendorId.toLowerCase(Locale.ROOT), deviceId.toLowerCase(Locale.ROOT));
        return lookup(db -> Optional.ofNullable(db.deviceNameById.get(deviceKey)));
    }

    /**
     * Looks up a subsystem's name.
     * @param vendorId the vendor ID in hex
     * @param deviceId the device ID in hex
     * @param subsysVendorId the subsystem vendor ID in hex
     * @param subsysDeviceId the subsystem device ID in hex
     * @return the subsystem's name, if the IDs are known
     */
    public Optional<String> subsystemName(String vendorId, String deviceId, String subsysVendorId, String subsysDeviceId) {
        if (vendorId == null || deviceId == null || subsysVendorId == null || subsysDeviceId == null) {
            return Optional.empty();
        }
        String subsysKey = subsystemKey(
            vendorId.toLowerCase(Locale.ROOT),
            deviceId.toLowerCase(Locale.ROOT),
            subsysVendorId.toLowerCase(Locale.ROOT),
            subsysDeviceId.toLowerCase(Locale.ROOT)
        );
        return lookup(db -> Optional.ofNullable(db.subsystemNameById.get(subsysKey)));
    }

    /**
     * Looks up the names of a device class: its base class, subclass and programming interface, as the Class Code
     * register holds them.
     * @param classCode the Class Code register as six hex digits: base class, subclass, programming interface
     * @return the names from the base class, ending before the first part pci.ids does not name; empty if the base
     *         class is unknown or the code is not six hex digits
     */
    public List<String> deviceClassNames(String classCode) {
        if (classCode == null || !HexNormalizer.isHexDigits(classCode.trim(), CLASS_CODE_DIGITS)) {
            return List.of();
        }
        String code = classCode.trim().toLowerCase(Locale.ROOT);
        List<String> names = new ArrayList<>();
        for (int length = CLASS_ID_LENGTH; length <= code.length(); length += CLASS_ID_LENGTH) {
            String id = code.substring(0, length);
            Optional<String> name = lookup(db -> Optional.ofNullable(db.classNameById.get(id)));
            if (name.isEmpty()) {
                break;
            }
            names.add(name.get());
        }
        return List.copyOf(names);
    }
}

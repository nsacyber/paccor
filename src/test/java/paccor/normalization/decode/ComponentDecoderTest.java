package paccor.normalization.decode;

import java.util.HexFormat;
import java.util.List;
import java.util.Optional;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.DERUTF8String;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import paccor.normalization.registry.ComponentClassRegistry;
import paccor.normalization.registry.Registries;
import paccor.tcg.credential.ComponentAddress;
import paccor.tcg.credential.ComponentClassTrait;
import paccor.tcg.credential.NetworkMACTrait;
import paccor.tcg.credential.PENTrait;
import paccor.tcg.credential.TCGObjectIdentifier;
import paccor.tcg.credential.TraitMap;
import paccor.tcg.credential.UTF8StringTrait;

/**
 * Tests reading components as their component class registry defines them. The components are the samples of each
 * registry's examples.
 */
class ComponentDecoderTest {

    private static final ComponentDecoder DECODER = new ComponentDecoder(Registries.bundled());

    private static final ASN1ObjectIdentifier TCG = TCGObjectIdentifier.tcgRegistryComponentClassTcg;

    private static final ASN1ObjectIdentifier SMBIOS = TCGObjectIdentifier.tcgRegistryComponentClassDmtf;

    private static final ASN1ObjectIdentifier PCIE = TCGObjectIdentifier.tcgRegistryComponentClassPcie;

    private static final ASN1ObjectIdentifier STORAGE = TCGObjectIdentifier.tcgRegistryComponentClassDisk;

    private static final List<String> NVM_EXPRESS =
            List.of("Mass storage controller", "Non-Volatile memory controller", "NVM Express");

    @Test
    void traitsOfComponent() {
        TraitMap traits = TraitMap.builder()
                .trait(ComponentClassTrait.builder()
                        .traitRegistry(TCG)
                        .traitValue(new DEROctetString(HexFormat.of().parseHex("00090002")))
                        .build())
                .trait(utf8(TCGObjectIdentifier.tcgTrCatComponentManufacturer, "8086"))
                .trait(utf8(TCGObjectIdentifier.tcgTrCatComponentModel, "157B"))
                .trait(PENTrait.builder()
                        .traitCategory(TCGObjectIdentifier.tcgTrCatPen)
                        .traitValue(new ASN1ObjectIdentifier("1.3.6.1.4.1.343"))
                        .build())
                .trait(NetworkMACTrait.builder()
                        .traitCategory(TCGObjectIdentifier.tcgTrCatNetworkMac)
                        .traitValue(new ComponentAddress(TCGObjectIdentifier.tcgAddressEthernetMac,
                                new DERUTF8String("001B21AABBCC")))
                        .build())
                .build();

        DecodedComponent component = DECODER.decode(traits);

        Assertions.assertEquals(Optional.of(ComponentClassRegistry.TCG), component.registry());
        Assertions.assertEquals("00090002", component.classValue());
        Assertions.assertEquals(List.of("Network Adapter", "Ethernet Adapter"), component.classNames());
        assertPrimary(component, TCGObjectIdentifier.tcgTrCatComponentManufacturer, "Intel Corporation");
        assertPrimary(component, TCGObjectIdentifier.tcgTrCatComponentModel, "I210 Gigabit Network Connection");
        assertPrimary(component, TCGObjectIdentifier.tcgTrCatPen, "Intel Corporation");
        DecodedField mac = component.field(TCGObjectIdentifier.tcgTrCatNetworkMac).orElseThrow();
        Assertions.assertEquals("Ethernet MAC address", mac.label());
        Assertions.assertEquals("00:1B:21:AA:BB:CC", mac.primaryPart().orElseThrow().readable());
        Assertions.assertEquals("Intel Corporate", mac.otherParts().get(0).readable());
    }

    @Test
    void tcgClassValuesAndComponentWithoutClass() {
        Assertions.assertEquals(List.of("Microprocessor", "SoC"),
                DECODER.decode(component(TCG, "00010009", "Sample", "Sample", null, null)).classNames());
        Assertions.assertEquals(List.of("Memory", "DDR5 Memory"),
                DECODER.decode(component(TCG, "0006001D", "Sample", "Sample", null, null)).classNames());
        Assertions.assertEquals(List.of("Container"),
                DECODER.decode(component(TCG, "000200FF", "Sample", "Sample", null, null)).classNames());

        DecodedComponent v1 = DECODER.decode(component(null, null, "8086", "157B", null, null));
        Assertions.assertEquals(Optional.empty(), v1.registry());
        Assertions.assertEquals(List.of(), v1.classNames());
        assertPrimary(v1, TCGObjectIdentifier.tcgTrCatComponentModel, "I210 Gigabit Network Connection");
    }

    @Test
    void pcieComponents() {
        DecodedComponent sample1 = DECODER.decode(component(PCIE, "00010802",
                "0104:036F:Sample VPD Manufacture ID 1", "3467:24A7:Sample VPD Part Number 1",
                "9964DD12785FA237:Sample VPD Serial Number 1", "78"));
        Assertions.assertEquals(NVM_EXPRESS, sample1.classNames());
        DecodedField manufacturer = sample1.field(TCGObjectIdentifier.tcgTrCatComponentManufacturer).orElseThrow();
        Assertions.assertEquals(List.of("Vendor", "Subsystem vendor", "VPD manufacturer"),
                manufacturer.parts().stream().map(FieldPart::label).toList());
        Assertions.assertEquals("0104:036f:Sample VPD Manufacture ID 1", manufacturer.canonical());
        DecodedField serial = sample1.field(TCGObjectIdentifier.tcgTrCatComponentSerial).orElseThrow();
        Assertions.assertEquals("Sample VPD Serial Number 1", serial.primaryPart().orElseThrow().readable());
        Assertions.assertEquals("99-64-DD-12-78-5F-A2-37", serial.otherParts().get(0).readable());

        DecodedComponent intel = DECODER.decode(component(PCIE, "00020000", "8086:103C:", "550A:8CA0:", null, "20"));
        Assertions.assertEquals(List.of("Network controller", "Ethernet controller"), intel.classNames());
        DecodedField vendor = intel.field(TCGObjectIdentifier.tcgTrCatComponentManufacturer).orElseThrow();
        Assertions.assertEquals("Intel Corporation", vendor.primaryPart().orElseThrow().readable());
        Assertions.assertEquals("Hewlett-Packard Company", vendor.otherParts().get(0).readable());
        assertPrimary(intel, TCGObjectIdentifier.tcgTrCatComponentModel, "Ethernet Connection (18) I219-LM");
    }

    @Test
    void storageComponents() {
        DecodedComponent ata = DECODER.decode(component(STORAGE, "00000002", "ABCDEF", "Sample Model Number 1",
                "Sample Serial 1:112233445", "FW Ver 1"));
        Assertions.assertEquals(List.of("ATA", "3.5 inch"), ata.classNames());
        Assertions.assertEquals("IEEE company ID",
                ata.field(TCGObjectIdentifier.tcgTrCatComponentManufacturer).orElseThrow().parts().get(0).label());
        DecodedField ataSerial = ata.field(TCGObjectIdentifier.tcgTrCatComponentSerial).orElseThrow();
        Assertions.assertEquals("Sample Serial 1", ataSerial.primaryPart().orElseThrow().value());
        Assertions.assertEquals("112233445", ataSerial.otherParts().get(0).value());

        DecodedComponent scsi = DECODER.decode(component(STORAGE, "0100007F", "EXAMPLE", "SCSI Model 2",
                "123456789ABCDEF:Sample SCSI Serial Number 2", "SV B"));
        Assertions.assertEquals(List.of("SCSI", "Unknown or no device type"), scsi.classNames());
        Assertions.assertEquals(List.of(FieldPart.of("Peripheral qualifier", "11b")), scsi.classParts());
        assertPrimary(scsi, TCGObjectIdentifier.tcgTrCatComponentSerial, "Sample SCSI Serial Number 2");

        // The sample's vendor ID, ABCD, is one pci.ids knows
        DecodedComponent nvme = DECODER.decode(component(STORAGE, "02010802", "ABCD:1234:ABCDEF", "M2",
                "1122334455667788ABCDEF99AABBCCDD:SN1:nqn.2014-08.com.example:nvme:nvm-subsystem-sn-d78432",
                "00020000:FW3"));
        Assertions.assertEquals(List.of("NVMe", "Mass storage controller", "Non-Volatile memory controller",
                "NVM Express"), nvme.classNames());
        assertPrimary(nvme, TCGObjectIdentifier.tcgTrCatComponentManufacturer, "Vadatech Inc.");
        DecodedField nvmeSerial = nvme.field(TCGObjectIdentifier.tcgTrCatComponentSerial).orElseThrow();
        Assertions.assertEquals("SN1", nvmeSerial.primaryPart().orElseThrow().value());
        Assertions.assertEquals("nqn.2014-08.com.example:nvme:nvm-subsystem-sn-d78432",
                nvmeSerial.otherParts().get(1).value());
        DecodedField revision = nvme.field(TCGObjectIdentifier.tcgTrCatComponentRevision).orElseThrow();
        Assertions.assertEquals("FW3", revision.primaryPart().orElseThrow().value());
        Assertions.assertEquals("NVMe 2.0", revision.otherParts().get(0).readable());
    }

    @Test
    void smbiosComponents() {
        DecodedComponent bios = DECODER.decode(component(SMBIOS, "00003307", "Sample BIOS Vendor", "Q1.09.xyz", null,
                "080F"));
        Assertions.assertEquals(List.of("BIOS"), bios.classNames());
        assertPrimary(bios, TCGObjectIdentifier.tcgTrCatComponentRevision, "8.15");
        Assertions.assertEquals(Optional.of("ACPI, USB Legacy, LS-120 SuperDisk boot, ATAPI ZIP drive boot, "
                        + "BIOS Boot Specification, Function key-initiated network service boot, "
                        + "Targeted content distribution"), bios.classParts().get(0).name());

        Assertions.assertEquals(List.of("Baseboard", "Motherboard (includes processor, memory, and I/O)"),
                DECODER.decode(component(SMBIOS, "0002000A", "Sample", "Sample", null, null)).classNames());

        DecodedComponent chassis = DECODER.decode(component(SMBIOS, "00030003", "Sample Chassis Manufacturer", "03",
                null, null));
        Assertions.assertEquals(List.of("Chassis", "Desktop"), chassis.classNames());
        assertPrimary(chassis, TCGObjectIdentifier.tcgTrCatComponentModel, "Desktop");

        assertPrimary(DECODER.decode(component(SMBIOS, "00040003", "Sample", "C6", null, null)),
                TCGObjectIdentifier.tcgTrCatComponentModel, "Intel® Core™ i7 processor");
        assertPrimary(DECODER.decode(component(SMBIOS, "00040003", "Sample", "FE", null, null)),
                TCGObjectIdentifier.tcgTrCatComponentModel, "See Processor Family 2");

        DecodedComponent tpm = DECODER.decode(component(SMBIOS, "002B0000", "41424300", "0200", null,
                "0102030405060708"));
        Assertions.assertEquals(List.of("TPM"), tpm.classNames());
        assertPrimary(tpm, TCGObjectIdentifier.tcgTrCatComponentManufacturer, "ABC");
        assertPrimary(tpm, TCGObjectIdentifier.tcgTrCatComponentModel, "TPM 2.0");
        assertPrimary(tpm, TCGObjectIdentifier.tcgTrCatComponentRevision, "0102030405060708");
    }

    @Test
    void fieldWithoutTheRegistryFormIsOnePart() {
        DecodedComponent component = DECODER.decode(component(PCIE, "00020000", "Intel", "No colons", null, null));
        DecodedField manufacturer = component.field(TCGObjectIdentifier.tcgTrCatComponentManufacturer).orElseThrow();
        Assertions.assertEquals(List.of(FieldPart.of(ComponentDecoder.MANUFACTURER, "Intel")), manufacturer.parts());
        Assertions.assertEquals("Intel", manufacturer.canonical());
    }

    private static ComponentFields component(ASN1ObjectIdentifier registry, String classValue, String manufacturer,
                                             String model, String serial, String revision) {
        return new ComponentFields(registry, classValue, manufacturer, model, serial, revision, null, List.of());
    }

    private static UTF8StringTrait utf8(ASN1ObjectIdentifier category, String value) {
        return UTF8StringTrait.builder().traitCategory(category).traitValue(new DERUTF8String(value)).build();
    }

    private static void assertPrimary(DecodedComponent component, ASN1ObjectIdentifier category, String expected) {
        DecodedField field = component.field(category).orElseThrow(() -> new AssertionError("No " + category));
        Assertions.assertEquals(expected, field.primaryPart().map(FieldPart::readable).orElse(null), field.label());
    }
}

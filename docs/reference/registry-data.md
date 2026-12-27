# Registry Data

paccor reads a component's identifiers the way its component class registry defines them. Some fields hold several
register values joined by colons, such as a PCIe `componentManufacturer` of `8086:103C:` (vendor ID, subsystem vendor
ID, VPD manufacturer). paccor splits each field into those parts and uses public registry data for two things:

- **Names.** `paccor view --list-components` will show each part by name. For example,
  `Intel Corporation` for vendor ID `8086`. The Java API is `ComponentDecoder` in `paccor.normalization.decode`.
- **Matching.** The `NORMALIZED` component matcher compares each part in one form. IDs and register values are compared
  as lowercase hex with leading zeros. A PCI vendor written by name is compared as its vendor ID. Vital Product Data and
  other strings are compared as they are. See [Matching](#matching).

## The files

| File | What it holds | Download | Bundled copy in this repository |
|---|---|---|---|
| `pci.ids` | PCI vendor, device, subsystem and device class names | [pci-ids.ucw.cz](https://pci-ids.ucw.cz/v2.2/pci.ids) | `scripts/pci.ids` |
| `oui.csv` | IEEE MA-L assignments (Organizationally Unique Identifiers) | [standards-oui.ieee.org](https://standards-oui.ieee.org/oui/oui.csv) | `src/main/resources/paccor/registry/oui.csv` |
| `cid.csv` | IEEE Company ID (CID) assignments | [standards-oui.ieee.org](https://standards-oui.ieee.org/cid/cid.csv) | `src/main/resources/paccor/registry/cid.csv` |
| `enterprise-numbers` | IANA Private Enterprise Numbers | [iana.org](https://www.iana.org/assignments/enterprise-numbers.txt) | `scripts/enterprise-numbers` |
| `component-class.json` | Class value names of the TCG, SMBIOS and Storage registries, and the SMBIOS structure values they reference | maintained here, from the specifications below | `src/main/resources/paccor/registry/component-class.json` |

The scripts also use `pci.ids` and `enterprise-numbers`. Those two are kept in `scripts/`. The build copies
them into the jar as a resource under `paccor/registry/` with the other files above.

Each file is read once the first time something needs it.

### Updating the bundled copies

Download each file from the link above and replace the copy in the repository. Then run the tests.
`RegistriesTest` checks a well-known entry in each bundled file.

`component-class.json` is updated by hand. `ComponentClassJsonHelper` reads `component-class.json`. Its fields are listed in [Field Sets](field-sets.md) and [JSON Schemas](json-schemas.md). Its sections and sources:

| Section | Source |
|---|---|
| `TCG` | TCG Component Class Registry, Table 1 (revision 14) |
| `SMBIOS` | [SMBIOS Component Class Registry][spec-smbios-component-class-registry-v1r01], with the type names of DMTF DSP0134, the SMBIOS Reference Specification (3.10.0) |
| `SMBIOS Fields` | DSP0134 Table 23, Processor Family, and Tables 8 and 9, the Firmware Characteristics Extension Bytes |
| `STORAGE` | [Storage Component Class Registry][spec-storage-component-class-registry-v1-0r22]: ATA form factors from the NOMINAL FORM FACTOR field (ACS-4 table 241, ACS-5 table 254), and SCSI peripheral device types from SPC-5 table 150 |

## Where paccor looks

Every copy found is read, in this order:

1. A file named for the data, such as by the `PCI_IDS_PATH` system property for `pci.ids`.
2. The registry directories, in order. Name them with the `paccor.registry.dirs` system property, separated by the
   platform's path separator (`:` on Linux). A directory may hold any of the files above, by the same name, optionally
   compressed with gzip (`pci.ids.gz`).
3. The copies a Linux distribution installs:
    - `pci.ids` at `/usr/share/hwdata/pci.ids`, `/usr/share/misc/pci.ids` or `/usr/share/pci.ids`, or the same path
      with `.gz` added.
    - `oui.csv` and `cid.csv` in `/usr/share/ieee-data/`.
4. The copy bundled with paccor.

Each lookup uses the first copy that has the entry. A newer copy can therefore hold only the entries it adds or changes.
Entries it does not have still come from the system or bundled copies. A copy that cannot be read is skipped with a
warning in the log.

An application can configure this itself:

```java
Registries registries = Registries.builder()
        .directory(Path.of("/etc/my/registry"))
        .build();
Registries.setShared(registries);              // used by matching, PciIdsRegistry.get() and ComponentDecoder.shared()
DecodedComponent component = new ComponentDecoder(registries).decode(traits);
```

`Registries.bundled()` reads only the bundled copies, for output that must not depend on the host.

## Field forms

| Registry | Field | Parts |
|---|---|---|
| PCIe | componentClassValue | `00` and the Class Code register, named with the device classes of `pci.ids` |
| | componentManufacturer | Vendor ID : Subsystem Vendor ID : VPD MN |
| | componentModel | Device ID : Subsystem ID : VPD PN |
| | componentSerial | Device Serial Number (EUI-64) : VPD SN |
| | componentRevision | Revision ID |
| Storage, ATA (`00`) | componentClassValue | `000000` and the NOMINAL FORM FACTOR |
| | componentManufacturer | IEEE company ID of the World Wide Name |
| | componentSerial | SERIAL NUMBER : unique ID of the World Wide Name |
| Storage, SCSI (`01`) | componentClassValue | `010000` and INQUIRY byte 0: PERIPHERAL QUALIFIER (bits 7:5), PERIPHERAL DEVICE TYPE (bits 4:0) |
| | componentSerial | VPD device identifier : PRODUCT SERIAL NUMBER |
| Storage, NVMe (`02`) | componentClassValue | `02` and the PCIe Class Code |
| | componentManufacturer | VID : SSVID : IEEE OUI |
| | componentSerial | FGUID : SN : SUBNQN |
| | componentRevision | VER : FR |
| SMBIOS | componentClassValue | `00`, structure type, `00`, type specific value; for the BIOS, `0000` and Firmware Characteristics Extension Bytes 1 and 2 |
| | BIOS componentRevision | System BIOS Major Release, Minor Release |
| | Chassis componentModel | chassis type |
| | Processor componentModel | Processor Family |
| | TPM componentManufacturer | Vendor ID (four ASCII characters) |
| | TPM componentModel | Major and Minor Spec Version |
| TCG | componentClassValue | category (two most significant bytes) and sub-category |

A field that does not have its registry's form, such as a PCIe manufacturer without colons, is read and compared as
one value. For a TCG component, or one without a class, a manufacturer and model that are four hex digits are named
as a PCI vendor and device, as certificates often hold for network adapters. Those fields are still compared as
written.

## Matching

`ComponentMatcher.NORMALIZED`, the default, applies two translators. `StringSynonymTranslator` runs first: it trims
values, collapses whitespace, compares manufacturer and model without case, and treats `Unknown` and `N/A` as empty.
`RegistryFieldTranslator` then rewrites each part of the manufacturer, model, serial and revision of a PCIe, Storage or
SMBIOS component in its compared form. With both applied, these pairs match:

- PCIe `Intel Corporation:103C:` and `8086:103c:`
- NVMe `8086:8086:5CD2E4` and `Intel Corporation:8086:5cd2e4`
- SMBIOS Processor model `C6` and `0x00C6`

A Storage or SMBIOS field is read with the componentClassValue of its component, because the class sets the field's
form. An ATA manufacturer is never read as a PCI vendor, for example. `--ignore-pcie-vpd` still leaves the VPD part
out of PCIe fields.

--8<-- "_includes/specification-links.md"

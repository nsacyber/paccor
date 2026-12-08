using HardwareManifestPlugin;
using HardwareManifestProto;
using OidsProto;
using StorageAta;
using StorageLib;
using StorageLib.Linux;
using StorageLib.Windows;
using StorageNvme;
using StorageScsi;
using System.Buffers.Binary;
using System.Collections.Immutable;
using System.Runtime.InteropServices;
using System.Text;

namespace Storage;
public sealed class StorageHardwareManifestPlugin : HardwareManifestPluginBase {
    public static readonly string TraitDescription = "Storage Component Class Registry";
    public static readonly string TraitDescriptionUri = "https://trustedcomputinggroup.org/wp-content/uploads/Storage-Component-Class-Registry-Version-1.0-Revision-22_pub.pdf";
    public static readonly string PluginName = "paccor.storage";
    public static readonly string PluginDescription = "Collect hardware identifiers according to the Storage Component Class Registry.";

    public StorageHardwareManifestPlugin() {
        Name = PluginName;
        Description = PluginDescription;
        CollectsV2HardwareInformation = true;
    }

    public override bool GatherHardwareIdentifiers() {
        ImmutableList<StorageDiskDescriptor> disks = [];
        if (RuntimeInformation.IsOSPlatform(OSPlatform.Linux)) {
            disks = StorageLinux.GetPhysicalDevicePaths();
        } else if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows)) {
            disks = StorageWin.DescribePhysicalDisks();
        } else {
            throw new PlatformNotSupportedException("Storage collection supports Windows and Linux only.");
        }

        bool nvmeValid = StorageNvmeHelpers.CollectNvmeData(out List<StorageNvmeData> nvmeData, disks);
        bool ataValid = StorageAtaHelpers.CollectAtaData(out List<StorageAtaData> ataData, disks);
        bool scsiValid = StorageScsiHelpers.CollectScsiData(out List<StorageScsiData> scsiData, disks);

        if (!nvmeValid || !ataValid || !scsiValid) {
            // Throw with a reason rather than returning false, so the host can report which collector failed.
            string failed = string.Join(", ", new[] { (nvmeValid, "NVMe"), (ataValid, "ATA"), (scsiValid, "SCSI") }
                .Where(result => !result.Item1)
                .Select(result => result.Item2));
            throw new InvalidDataException("Could not read the identifiers of every " + failed + " storage device.");
        }

        AddComponentsToManifestV2(nvmeData, ataData, scsiData, ManifestV2);

        return true;
    }

    internal static void AddComponentsToManifestV2(List<StorageNvmeData> nvmeData, List<StorageAtaData> ataData, List<StorageScsiData> scsiData, ManifestV2 manifest) {
        string storageRegistryOid = OidsUtils.Find(TCG_REGISTRY_COMPONENTCLASS_NODE.TcgRegistryComponentclassDisk);
        foreach (StorageAtaData data in ataData) {
            ComponentIdentifier component = new() {
                COMPONENTCLASS = new ComponentClass {
                    COMPONENTCLASSREGISTRY = storageRegistryOid,
                    COMPONENTCLASSVALUE = "000000" + ATA_FormFactor(data.Capabilities.FormFactor)
                },
                MANUFACTURER = ATA_AOI(data.Identify.WWN),
                MODEL = ATA_String(data.Strings.MN),
                SERIAL = ATA_String(data.Strings.SN) + ":" + ATA_UNIQUEID(data.Identify.WWN),
                REVISION = ATA_String(data.Strings.FR)
            };
            manifest.COMPONENTS.Add(component);
        }
        foreach (StorageNvmeData data in nvmeData) {
            ComponentIdentifier component = new() {
                COMPONENTCLASS = new ComponentClass {
                    COMPONENTCLASSREGISTRY = storageRegistryOid,
                    COMPONENTCLASSVALUE = "02" + data.ClassCode.Hex
                },
                MANUFACTURER = NVMe_Val(data.NvmeCtrl.VID, true) + ":" + NVMe_Val(data.NvmeCtrl.SSVID, true) + ":" + NVMe_OUI(data.NvmeCtrl.IEEE),
                MODEL = NVMe_String(data.NvmeCtrl.MN),
                SERIAL = NVMe_Val(data.NvmeCtrl.FGUID, false) + ":" + NVMe_String(data.NvmeCtrl.SN) + ":" + NVMe_String(data.NvmeCtrl.SUBNQN),
                REVISION = NVMe_Val(data.NvmeCtrl.VER, true) + ":" + NVMe_String(data.NvmeCtrl.FR)
            };
            manifest.COMPONENTS.Add(component);
        }

        foreach (StorageScsiData data in scsiData) {
            ComponentIdentifier component = new() {
                COMPONENTCLASS = new ComponentClass {
                    COMPONENTCLASSREGISTRY = storageRegistryOid,
                    COMPONENTCLASSVALUE = "010000" + SPC_INQUIRY_Class(data.Inquiry.PeripheralQualifierAndDeviceType)
                },
                MANUFACTURER = SPC_INQUIRY_String(data.Inquiry.T10VendorIdentification),
                MODEL = SPC_INQUIRY_String(data.Inquiry.ProductIdentification),
                SERIAL = SPC_VPD_DI_UNIQUEID_String(data.Vpd83) + ":" + SPC_VPD_SN_String(data.Vpd80),
                REVISION = SPC_INQUIRY_String(data.Inquiry.ProductRevisionLevel)
            };
            manifest.COMPONENTS.Add(component);
        }
    }

    internal static string ATA_FormFactor(byte[] ff) {
        byte[] ffClone = (byte[])ff.Clone();

        string hex = NVMe_Val(ffClone, false);

        string ffStr = "";

        // Least significant 4 bits of the 8 byte Form Factor field
        if (hex.Length == 16 && hex.StartsWith("80000000")) {
            ffStr = "0" + hex[^1];
        } else if (hex.Length == 16 && hex.EndsWith("00000080")) {
            ffStr = "0" + hex[1];
        }

        return ffStr;
    }

    internal static string ATA_AOI(byte[] wwn) {
        byte[] wwnClone = ATA_Rotate(wwn);

        string hex = NVMe_Val(wwnClone, false);

        string wwnStr = "";

        // Word 108 bits 11:0 and word 109 bits 15:4 contain the OUI/AOI
        if (hex.Length == 16) {
            wwnStr = hex[1..7];
        }

        return wwnStr;
    }

    internal static string ATA_UNIQUEID(byte[] wwn) {
        byte[] wwnClone = ATA_Rotate(wwn);

        string hex = NVMe_Val(wwnClone, false);

        string wwnStr = "";

        // Word 109 bits 3:0, word 110:111 contain the UNIQUE ID
        if (hex.Length == 16) {
            wwnStr = hex[7..16];
        }

        return wwnStr;
    }

    internal static byte[] ATA_Rotate(byte[] val) {
        byte[] valClone = (byte[])val.Clone();
        int len = valClone.Length - valClone.Length % 2;
        for (int i = 0; i < len; i += 2) {
            byte swap = valClone[i];
            valClone[i] = valClone[i + 1];
            valClone[i + 1] = swap;
        }
        return valClone;
    }

    internal static string ATA_String(byte[] val) {
        byte[] valClone = ATA_Rotate(val);
        return Encoding.ASCII.GetString(valClone).Trim(' ', '\0');
    }

    internal static string NVMe_Val(byte val) {
        byte valClone = val;
        return NVMe_Val([valClone], false);
    }

    internal static string NVMe_Val(byte[] val, bool littleEndianField) {
        byte[] valClone = (byte[])val.Clone();

        if (littleEndianField) {
            Array.Reverse(valClone);
        }
        return Convert.ToHexString(valClone).PadLeft(valClone.Length / 2 + valClone.Length % 2, '0');
    }

    internal static string NVMe_OUI(byte[] val) {
        byte[] valClone = (byte[])val.Clone();

        // These fields are specified to be little endian
        return NVMe_Val(valClone, true);
    }

    internal static string NVMe_String(byte[] val) {
        byte[] valClone = (byte[])val.Clone();
        return Encoding.ASCII.GetString(valClone).TrimEnd(' ', '\0');
    }

    internal static string SPC_INQUIRY_Class(byte val) {
        return Convert.ToHexString([val]).PadLeft(2, '0');
    }

    internal static string SPC_INQUIRY_String(byte[] val) {
        byte[] valClone = (byte[])val.Clone();
        return Encoding.ASCII.GetString(valClone);
    }

    internal static string SPC_VPD_SN_String(byte[] vpdPage80) {
        if (vpdPage80.Length < 5) {
            return string.Empty;
        }

        int end = Math.Min(4 + BinaryPrimitives.ReadUInt16BigEndian(vpdPage80.AsSpan(2, 2)), vpdPage80.Length);
        return SPC_INQUIRY_String(vpdPage80[4..end]);
    }

    internal static string SPC_VPD_DI_UNIQUEID_String(byte[] vpdPage83) {
        if (vpdPage83.Length < 5) {
            return string.Empty;
        }

        // PAGE LENGTH is unsigned. Inquiry re-reads a page at its reported length, so a shorter buffer is not parsed.
        int vpdPage83Len = BinaryPrimitives.ReadUInt16BigEndian(vpdPage83.AsSpan(2, 2)) + 4;
        if (vpdPage83.Length < vpdPage83Len) {
            return string.Empty;
        }

        ReadOnlySpan<byte> ddList = vpdPage83.AsSpan(4, vpdPage83Len - 4);
        byte[] dd1List = [];
        byte[] dd2List = [];
        List<byte[]> dd3List = [];
        int pos = 0;
        // Each designation descriptor is a 4-byte header (byte 1: designator type, byte 3: designator length) followed by
        // the designator. Parsing stops at the first descriptor that does not fit, keeping the ones before it.
        while (pos + 4 <= ddList.Length) {
            byte dType = (byte)(ddList[pos + 1] & 0x0F);
            int dLen = ddList[pos + 3];
            int dStart = pos + 4;
            if (dStart + dLen > ddList.Length) {
                break;
            }

            byte[] d = ddList.Slice(dStart, dLen).ToArray();
            pos = dStart + dLen;
            if (dLen == 0) {
                continue;
            }

            switch (dType) {
                case 1:
                    dd1List = d;
                    break;
                case 2:
                    dd2List = d;
                    break;
                case 3:
                    dd3List.Add(d);
                    break;
                default:
                    break;
            }
        }

        if (dd3List.Count == 0 && dd2List.Length != 8 && dd1List.Length <= 8) {
            return string.Empty;
        } else if (dd3List.Count > 0) {
            // Index of the last NAA designator of each NAA type (0 through 6), if any.
            int?[] naaTypes = new int?[7];
            for (int i = 0; i < dd3List.Count; i++) {
                if (dd3List[i].Length < 8) {
                    continue;
                }
                int naa = (dd3List[i][0] & 0xF0) >> 4;
                if (naa > 6) {
                    continue;
                }

                naaTypes[naa] = i;
            }

            byte[]? Naa(int type, int length) =>
                naaTypes[type] is int index && dd3List[index].Length == length ? dd3List[index] : null;

            if (Naa(0x06, 16) is byte[] naa6) {
                return NVMe_Val(naa6, false)[7..32];
            } else if (Naa(0x05, 8) is byte[] naa5) {
                return NVMe_Val(naa5, false)[7..16];
            } else if (Naa(0x02, 8) is byte[] naa2) {
                string result = NVMe_Val(naa2, false);
                return result[1..4] + result[10..16];
            } else if (Naa(0x03, 8) is byte[] naa3) {
                return NVMe_Val(naa3, false)[1..];
            } else {
                return string.Empty;
            }
        } else if (dd2List.Length == 8) {
            return NVMe_Val(dd2List[3..8], false);
        } else if (dd1List.Length > 8) { // VENDOR SPECIFIC IDENTIFIER byte 8 to end
            return SPC_INQUIRY_String(dd1List[8..]);
        }

        return string.Empty;
    }
}

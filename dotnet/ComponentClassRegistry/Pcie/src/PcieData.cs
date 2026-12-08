using PcieLib;
using PcieWinCfgMgr;
using System.Runtime.InteropServices;

namespace Pcie;

internal class PcieData {

    public IDictionary<int, IList<PcieDevice>> Devices {
        get;
        private init;
    } = new Dictionary<int, IList<PcieDevice>>();

    /// <summary>
    /// True if construction was successful. False if any errors found.
    /// </summary>
    public bool Valid {
        get;
        private set;
    }

    public static PcieData Collect() {
        PcieData pcie = new();

        if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows)) {
            pcie.Valid = CollectPcieWindows(pcie.Devices);
        } else if (RuntimeInformation.IsOSPlatform(OSPlatform.Linux)) {
            pcie.Valid = CollectPcieLinux(pcie.Devices);
        } else {
            throw new PlatformNotSupportedException("PCIe collection supports Windows and Linux only.");
        }

        // Parse Data should be the same on Windows and Linux if I can get raw PCIe config data on Windows.

        return pcie;
    }

    private static bool CollectPcieWindows(IDictionary<int, IList<PcieDevice>> devices) {
        if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows)) {
            return false;
        }

        bool gotInstanceIds = PciWinCfgMgr.GetAllPciDeviceInstanceIds(out List<string> pciDeviceInstanceIds);
        
        if (!gotInstanceIds) {
            throw new InvalidDataException("Could not list the PCI devices from the Configuration Manager.");
        }

        foreach (string pciDeviceInstanceId in pciDeviceInstanceIds) {
            bool gotConfig = PciWinCfgMgr.CreateMockConfigBufferFromPciDeviceInstanceId(out byte[] config, out bool isLittleEndian, out bool present, pciDeviceInstanceId);

            if (!gotConfig) {
                if (!present) {
                    continue; // Listed by the enumerator, but the hardware is not in the system.
                }
                throw new InvalidDataException("Could not read the configuration of PCI device " + pciDeviceInstanceId + ".");
            }

            PcieDevice device = new(config, Array.Empty<byte>(), isLittleEndian);

            // For Network Adapters, attempt to get the MAC
            switch (device.ClassCode.Hex[..4]) {
                case "0200":
                case "0280":
                case "0D11":
                    // Ask the network stack for the permanent address.
                    if (NetAdapterMac.GetPermanentAddressWindows(out byte[] mac, pciDeviceInstanceId)) {
                        device.NetworkMac = mac;
                    }
                    break;
            }

            if (!devices.ContainsKey(device.ClassCode.Class)) {
                devices.Add(device.ClassCode.Class, new List<PcieDevice>());
            }
            devices[device.ClassCode.Class].Add(device);
        }

        return true;
    }

    private static bool CollectPcieLinux(IDictionary<int, IList<PcieDevice>> devices) {
        if (!RuntimeInformation.IsOSPlatform(OSPlatform.Linux)) {
            return false;
        }
        // Is this program running with elevated privileges?
        if (LinuxImports.geteuid() != 0) {
            throw new UnauthorizedAccessException("Reading PCI configuration space and VPD requires root.");
        }

        const string pciBusFolderRoot = "/sys/bus/pci/devices";
        string[] deviceFolders = Directory.GetDirectories(pciBusFolderRoot);
        foreach (string folder in deviceFolders) {
            string folderPath = Path.GetFullPath(Path.Combine(pciBusFolderRoot, folder));
            
            // Define paths to collect PCIe data made available by the Linux Kernel
            string configFile = Path.GetFullPath(Path.Combine(folderPath, "config"));
            string vpdFile = Path.GetFullPath(Path.Combine(folderPath, "vpd"));
            string netFolder = Path.GetFullPath(Path.Combine(folderPath, "net"));
            byte[] configBytes = [];
            byte[] vpdBytes = [];

            // The configuration space identifies the device; if it can't be read, the collection fails.
            try {
                configBytes = CatReadAllBytes(configFile);
            } catch (IOException e) {
                throw new InvalidDataException("Could not read the configuration space of PCI device " + folder + ": " + e.Message, e);
            }
            if (configBytes.Length <= 0) {
                throw new InvalidDataException("The configuration space of PCI device " + folder + " is empty.");
            }

            // VPD is optional. A read error keeps the bytes read before it, and malformed VPD keeps the keywords
            // parsed before the malformed item.
            if (File.Exists(vpdFile)) {
                vpdBytes = CatReadAllBytes(vpdFile, keepPartialOnError: true);
            }

            PcieDevice device = new(configBytes, vpdBytes);

            // For Network Adapters, attempt to get the MAC
            if (Directory.Exists(netFolder)) {
                string[] interfaceFolders = Directory.GetDirectories(netFolder);
                
                if (interfaceFolders.Length >= 1) {
                    string interfaceName = Path.GetRelativePath(netFolder, interfaceFolders[0]);
                    switch (device.ClassCode.Hex[..4]) {
                        case "0200":
                        case "0280":
                        case "0D11":
                            // Ask the kernel for the permanent address.
                            if (NetAdapterMac.GetPermanentAddressLinux(out byte[] mac, interfaceName)) {
                                device.NetworkMac = mac;
                            }
                            break;
                    }
                }
            }
            
            if (!devices.ContainsKey(device.ClassCode.Class)) {
                devices.Add(device.ClassCode.Class, new List<PcieDevice>());
            }
            devices[device.ClassCode.Class].Add(device);
        }

        return true;
    }

    public static byte[] CatReadAllBytes(string path) {
        return CatReadAllBytes(path, false);
    }

    /// <summary>
    /// Reads a file until end of file. sysfs returns at most one page per read, and may report a size of 0 or a size
    /// larger than the data, so neither one read nor the reported length is relied on.
    /// </summary>
    /// <param name="path">File to read.</param>
    /// <param name="keepPartialOnError">If true, an I/O error ends the read and the bytes read so far are returned.</param>
    public static byte[] CatReadAllBytes(string path, bool keepPartialOnError) {
        // Standard ReadAllBytes uses FileShare.Read that can block access to the file during read
        // This can cause a race condition when the kernel attempts to update the system files I'm wanting to read.
        // FileShare.ReadWrite | FileShare.Delete should allow full concurrent access
        using FileStream fs = new(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        using MemoryStream ms = new();
        byte[] chunk = new byte[4096];
        try {
            int bytesRead;
            while ((bytesRead = fs.Read(chunk, 0, chunk.Length)) > 0) {
                ms.Write(chunk, 0, bytesRead);
            }
        } catch (IOException) when (keepPartialOnError) {
            // Keep what was read before the error.
        }
        return ms.ToArray();
    }
}
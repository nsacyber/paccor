package paccor.normalization.registry;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;
import java.util.zip.GZIPOutputStream;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import paccor.cli.TestSupport;

/**
 * Tests reading registry data from a registry directory, the system and the bundled copies.
 */
class RegistriesTest extends TestSupport {

    @Test
    void bundledDataNamesWellKnownEntries() {
        Registries registries = Registries.bundled();

        Assertions.assertEquals(Optional.of("Intel Corporation"), registries.pciIds().vendorName("8086"));
        Assertions.assertEquals(List.of("Mass storage controller", "Non-Volatile memory controller", "NVM Express"),
                registries.pciIds().deviceClassNames("010802"));
        Assertions.assertEquals(Optional.of("Intel Corporation"),
                registries.enterpriseNumbers().organization(new ASN1ObjectIdentifier("1.3.6.1.4.1.343")));
        Assertions.assertEquals(Optional.of("Intel Corporate"), registries.companyIds().organization("00-1B-21"));
        Assertions.assertEquals(Optional.of("Microprocessor"),
                registries.componentClasses().categoryName(ComponentClassTables.TCG, 0x00010000));
    }

    @Test
    void directoryCopyFallsBackToBundledCopy() throws IOException {
        Files.writeString(tempPath(RegistryFile.PCI_IDS.fileName()), """
                8086  Renamed Intel
                fffd  Directory Vendor
                """, StandardCharsets.UTF_8);
        Registries registries = Registries.builder().directory(tempDir()).skipSystemFiles(true).build();

        Assertions.assertEquals(Optional.of("Renamed Intel"), registries.pciIds().vendorName("8086"));
        Assertions.assertEquals(Optional.of("Directory Vendor"), registries.pciIds().vendorName("fffd"));
        Assertions.assertEquals(Optional.of("NVIDIA Corporation"), registries.pciIds().vendorName("10de"));
        Assertions.assertEquals(List.of(RegistrySource.of(RegistryFile.PCI_IDS,
                        tempPath(RegistryFile.PCI_IDS.fileName())), RegistrySource.bundled(RegistryFile.PCI_IDS)),
                registries.sources(RegistryFile.PCI_IDS));
    }

    @Test
    void gzipCopyIsReadAsItsContent() throws IOException {
        try (OutputStream out = new GZIPOutputStream(Files.newOutputStream(tempPath("enterprise-numbers.gz")))) {
            out.write("""
                    99999999
                      Example Enterprise
                        Contact
                          contact&example.com
                    """.getBytes(StandardCharsets.UTF_8));
        }
        Registries registries = Registries.builder().directory(tempDir()).skipSystemFiles(true).build();

        Assertions.assertEquals(Optional.of("Example Enterprise"),
                registries.enterpriseNumbers().organization(99999999L));
        Assertions.assertEquals(Optional.of("Intel Corporation"), registries.enterpriseNumbers().organization(343L));
    }

    @Test
    void namedFileComesBeforeDirectories() throws IOException {
        Path named = tempPath("named.ids");
        Files.writeString(named, "8086  Named Intel\n", StandardCharsets.UTF_8);
        Files.writeString(tempPath(RegistryFile.PCI_IDS.fileName()), "8086  Directory Intel\n",
                StandardCharsets.UTF_8);
        Registries registries = Registries.builder()
                .file(RegistryFile.PCI_IDS, named)
                .directory(tempDir())
                .skipSystemFiles(true)
                .build();

        Assertions.assertEquals(Optional.of("Named Intel"), registries.pciIds().vendorName("8086"));
    }

    @Test
    void unreadableCopyIsSkipped() throws IOException {
        Files.writeString(tempPath(RegistryFile.COMPONENT_CLASSES.fileName()), "not json", StandardCharsets.UTF_8);
        Registries registries = Registries.builder().directory(tempDir()).skipSystemFiles(true).build();

        Assertions.assertEquals(Optional.of("Microprocessor"),
                registries.componentClasses().categoryName(ComponentClassTables.TCG, 0x00010000));
    }

    @Test
    void enterpriseNumbersReadsOrganizationsOnly() throws IOException {
        EnterpriseNumbers numbers = EnterpriseNumbers.parse(new ByteArrayInputStream("""
                PRIVATE ENTERPRISE NUMBERS

                Decimal
                | Organization
                0
                  Reserved
                    Internet Assigned Numbers Authority
                      iana&iana.org
                343
                  Intel Corporation
                    Contact Name
                      contact&intel.com
                """.getBytes(StandardCharsets.UTF_8)));

        Assertions.assertEquals(Optional.of("Reserved"), numbers.organization(0L));
        Assertions.assertEquals(Optional.of("Intel Corporation"),
                numbers.organization(new ASN1ObjectIdentifier("1.3.6.1.4.1.343.2.1")));
        Assertions.assertEquals(Optional.empty(), numbers.organization(new ASN1ObjectIdentifier("1.3.6.1.4.2.343")));
    }

    @Test
    void companyIdsReadQuotedColumns() throws IOException {
        IeeeCompanyIds ids = IeeeCompanyIds.parse(new ByteArrayInputStream("""
                Registry,Assignment,Organization Name,Organization Address\r
                MA-L,286FB9,"Nokia Shanghai Bell Co., Ltd.","No.388 Ning Qiao Road, Shanghai"\r
                MA-L,38E2CA,"The ""Quoted"" Company",Address\r
                """.getBytes(StandardCharsets.UTF_8)));

        Assertions.assertEquals(Optional.of("Nokia Shanghai Bell Co., Ltd."), ids.organization("28:6f:b9"));
        Assertions.assertEquals(Optional.of("The \"Quoted\" Company"), ids.organization("38E2CA"));
        Assertions.assertEquals(Optional.empty(), ids.organization("Assignment"));
    }
}

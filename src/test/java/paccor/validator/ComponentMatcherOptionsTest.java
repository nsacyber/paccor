package paccor.validator;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.stream.IntStream;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.DERUTF8String;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import paccor.normalization.ComponentCanonicalizer;
import paccor.normalization.PlatformConfigurationNormalizer;
import paccor.tcg.credential.ComponentClass;
import paccor.tcg.credential.ComponentIdentifierV2;
import paccor.tcg.credential.Definitions;
import paccor.tcg.credential.PlatformConfigurationV2;
import paccor.tcg.credential.TCGObjectIdentifier;
import paccor.tcg.credential.TraitMap;

/**
 * Matcher options (ignored categories, PCIe VPD) and near-miss reporting.
 */
class ComponentMatcherOptionsTest {
    private static final byte[] CLASS_RAM = {0, 6, 0, 1};
    private static final byte[] CLASS_NIC = {0, 2, (byte) 0x80, 0};

    @Test
    void ignoredRevisionComparesLikeAnAbsentRevision() {
        TraitMap reported = component(TCGObjectIdentifier.tcgRegistryComponentClassTcg, CLASS_RAM, "Manufacturer A", "DIMM", "SN-1", "2.0");
        TraitMap certifiedOld = component(TCGObjectIdentifier.tcgRegistryComponentClassTcg, CLASS_RAM, "Manufacturer A", "DIMM", "SN-1", "1.0");
        TraitMap certifiedWithout = component(TCGObjectIdentifier.tcgRegistryComponentClassTcg, CLASS_RAM, "Manufacturer A", "DIMM", "SN-1", null);
        ComponentMatcher ignoringRevision = ComponentMatcher.configure()
                .ignoredCategory(TCGObjectIdentifier.tcgTrCatComponentRevision)
                .build();

        Assertions.assertFalse(ComponentMatcher.NORMALIZED.match(List.of(reported), List.of(certifiedOld)).complete());
        Assertions.assertFalse(ComponentMatcher.NORMALIZED.match(List.of(reported), List.of(certifiedWithout)).complete());
        Assertions.assertTrue(ignoringRevision.match(List.of(reported), List.of(certifiedOld)).complete());
        Assertions.assertTrue(ignoringRevision.match(List.of(reported), List.of(certifiedWithout)).complete());
        Assertions.assertEquals(Set.of(TCGObjectIdentifier.tcgTrCatComponentRevision),
                ignoringRevision.canonicalizer().ignoredCategories());
    }

    @Test
    void identityCategoriesCannotBeIgnored() {
        ComponentCanonicalizer.REQUIRED_IDENTITY_CATEGORIES.forEach(category ->
                Assertions.assertThrows(IllegalArgumentException.class,
                        () -> ComponentMatcher.configure().ignoredCategory(category).build()));
        Assertions.assertDoesNotThrow(() -> ComponentMatcher.configure()
                .ignoredCategory(TCGObjectIdentifier.tcgTrCatComponentSerial).build());
    }

    @Test
    void pcieVpdCanBeIgnoredInNormalizedAndRawModes() {
        TraitMap reported = component(TCGObjectIdentifier.tcgRegistryComponentClassPcie, CLASS_NIC,
                "8086:8086:", "1533:0000:", "0011223344556677:", null);
        TraitMap certified = component(TCGObjectIdentifier.tcgRegistryComponentClassPcie, CLASS_NIC,
                "8086:8086:Intel", "1533:0000:PN-1", "0011223344556677:SN-1", null);

        Assertions.assertFalse(ComponentMatcher.NORMALIZED.match(List.of(reported), List.of(certified)).complete());
        Assertions.assertTrue(ComponentMatcher.configure().ignorePcieVpd(true).build()
                .match(List.of(reported), List.of(certified)).complete());
        Assertions.assertTrue(ComponentMatcher.configure().raw(true).ignorePcieVpd(true).build()
                .match(List.of(reported), List.of(certified)).complete());
    }

    @Test
    void defaultOptionsBehaveLikeNormalized() {
        TraitMap reported = component(TCGObjectIdentifier.tcgRegistryComponentClassTcg, CLASS_RAM, "Manufacturer A ", "dimm", "unknown", null);
        TraitMap certified = component(TCGObjectIdentifier.tcgRegistryComponentClassTcg, CLASS_RAM, "Manufacturer A", "DIMM", "", null);
        Assertions.assertEquals(
                ComponentMatcher.NORMALIZED.match(List.of(reported), List.of(certified)).complete(),
                ComponentMatcher.configure().build().match(List.of(reported), List.of(certified)).complete());
        Assertions.assertEquals(
                ComponentMatcher.RAW.match(List.of(reported), List.of(certified)).complete(),
                ComponentMatcher.configure().raw(true).build().match(List.of(reported), List.of(certified)).complete());
    }

    @Test
    void differencesPairOnManufacturerAndModelThenOnSerial() {
        TraitMap reportedDimm = component(TCGObjectIdentifier.tcgRegistryComponentClassTcg, CLASS_RAM, "Manufacturer A", "DIMM", "SN-NEW", "1.0");
        TraitMap certifiedDimm = component(TCGObjectIdentifier.tcgRegistryComponentClassTcg, CLASS_RAM, "Manufacturer A", "DIMM", "SN-OLD", "1.0");
        TraitMap reportedRenamed = component(TCGObjectIdentifier.tcgRegistryComponentClassTcg, CLASS_NIC, "Manufacturer A", "NIC v2", "SN-NIC", null);
        TraitMap certifiedRenamed = component(TCGObjectIdentifier.tcgRegistryComponentClassTcg, CLASS_NIC, "Manufacturer A", "NIC", "SN-NIC", null);
        TraitMap unrelated = component(TCGObjectIdentifier.tcgRegistryComponentClassTcg, CLASS_RAM, "Other", "Thing", null, null);

        ComponentValidationReport report = ComponentValidator.compareComponents(
                List.of(reportedDimm, reportedRenamed),
                List.of(certifiedDimm, certifiedRenamed, unrelated),
                ComponentMatcher.NORMALIZED);

        Assertions.assertFalse(report.ok());
        Assertions.assertEquals(2, report.match().unmatchedExpected().size());
        Assertions.assertEquals(3, report.match().unmatchedActual().size());
        Assertions.assertEquals(2, report.differences().size());

        ComponentDifference serialChange = report.differences().stream()
                .filter(difference -> difference.expected().equals(reportedDimm)).findFirst().orElseThrow();
        Assertions.assertEquals(certifiedDimm, serialChange.actual());
        Assertions.assertEquals(List.of(TCGObjectIdentifier.tcgTrCatComponentSerial), categories(serialChange));
        Assertions.assertEquals(List.of("SN-NEW"), serialChange.differences().getFirst().expected());
        Assertions.assertEquals(List.of("SN-OLD"), serialChange.differences().getFirst().actual());
        Assertions.assertEquals("tcgTrCatComponentSerial", serialChange.differences().getFirst().categoryName());

        ComponentDifference modelChange = report.differences().stream()
                .filter(difference -> difference.expected().equals(reportedRenamed)).findFirst().orElseThrow();
        Assertions.assertEquals(certifiedRenamed, modelChange.actual());
        Assertions.assertEquals(List.of(TCGObjectIdentifier.tcgTrCatComponentModel), categories(modelChange));

        Assertions.assertTrue(report.issues().stream().anyMatch(issue -> issue.startsWith("Closest certificate component")
                && issue.contains("tcgTrCatComponentSerial: expected [SN-NEW], certificate [SN-OLD]")), report.detail());
    }

    @Test
    void differencesLeaveOutIgnoredCategories() {
        TraitMap reported = component(TCGObjectIdentifier.tcgRegistryComponentClassTcg, CLASS_RAM, "Manufacturer A", "DIMM", "SN-NEW", "2.0");
        TraitMap certified = component(TCGObjectIdentifier.tcgRegistryComponentClassTcg, CLASS_RAM, "Manufacturer A", "DIMM", "SN-OLD", "1.0");
        ComponentMatcher ignoringRevision = ComponentMatcher.configure()
                .ignoredCategory(TCGObjectIdentifier.tcgTrCatComponentRevision).build();

        List<ComponentDifference> differences = ignoringRevision.differences(
                ignoringRevision.match(List.of(reported), List.of(certified)));

        Assertions.assertEquals(1, differences.size());
        Assertions.assertEquals(List.of(TCGObjectIdentifier.tcgTrCatComponentSerial), categories(differences.getFirst()));
    }

    @Test
    void matchingComponentsHaveNoDifferencesAndTwoValueReportStillWorks() {
        TraitMap dimm = component(TCGObjectIdentifier.tcgRegistryComponentClassTcg, CLASS_RAM, "Manufacturer A", "DIMM", "SN-1", null);
        ComponentValidationReport report = ComponentValidator.compareComponents(List.of(dimm), List.of(dimm), ComponentMatcher.NORMALIZED);
        Assertions.assertTrue(report.ok());
        Assertions.assertTrue(report.differences().isEmpty());
        Assertions.assertTrue(report.match().complete());

        ComponentValidationReport legacy = new ComponentValidationReport(false, List.of("x"));
        Assertions.assertTrue(legacy.match().complete());
        Assertions.assertTrue(legacy.differences().isEmpty());
    }

    @Test
    void largeComponentListsMatchPromptly() {
        byte[] ram = {0, 6, 0, 1};
        List<TraitMap> reported = IntStream.range(0, Definitions.MAX_COLLECTION_ELEMENTS)
                .mapToObj(index -> component(TCGObjectIdentifier.tcgRegistryComponentClassTcg, ram, "Acme", "DIMM", "SN-" + index, null))
                .toList();
        List<TraitMap> certified = new ArrayList<>(reported.reversed());
        certified.set(0, component(TCGObjectIdentifier.tcgRegistryComponentClassTcg, ram, "Acme", "DIMM", "SN-OTHER", null));

        List<ComponentDifference> differences = Assertions.assertTimeoutPreemptively(Duration.ofSeconds(30), () -> {
            ComponentMatcher.MatchResult result = ComponentMatcher.NORMALIZED.match(reported, certified);
            Assertions.assertEquals(1, result.unmatchedExpected().size());
            Assertions.assertEquals(1, result.unmatchedActual().size());
            return ComponentMatcher.NORMALIZED.differences(result);
        });

        Assertions.assertEquals(1, differences.size());
        Assertions.assertEquals(List.of(TCGObjectIdentifier.tcgTrCatComponentSerial), categories(differences.getFirst()));
    }

    private static List<ASN1ObjectIdentifier> categories(ComponentDifference difference) {
        return difference.differences().stream().map(TraitDifference::category).toList();
    }

    private static TraitMap component(ASN1ObjectIdentifier registry, byte[] classValue, String manufacturer, String model,
                                      String serial, String revision) {
        ComponentIdentifierV2 component = ComponentIdentifierV2.builder()
                .componentClass(new ComponentClass(registry, new DEROctetString(classValue)))
                .componentManufacturer(new DERUTF8String(manufacturer))
                .componentModel(new DERUTF8String(model))
                .componentSerial(Optional.ofNullable(serial).map(DERUTF8String::new).orElse(null))
                .componentRevision(Optional.ofNullable(revision).map(DERUTF8String::new).orElse(null))
                .build();
        return PlatformConfigurationNormalizer.componentsForValidation(
                PlatformConfigurationV2.builder().componentIdentifier(component).build()).getFirst();
    }
}

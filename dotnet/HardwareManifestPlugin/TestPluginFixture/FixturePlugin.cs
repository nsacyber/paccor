using System.Text;
using HardwareManifestPlugin;

namespace TestPluginFixture;

/// <summary>
/// Reports its manufacturer from data/manufacturer.txt, read through the plugin context, and records its construction
/// in the file named by PACCOR_FIXTURE_MARKER so tests can tell whether the host constructed it.
/// </summary>
public sealed class FixturePlugin : HardwareManifestPluginBase {
    public const string PluginName = "fixture.plugin";

    public FixturePlugin() {
        Name = PluginName;
        Description = "Test fixture";
        CollectsV2HardwareInformation = true;
        string? marker = Environment.GetEnvironmentVariable("PACCOR_FIXTURE_MARKER");
        if (!string.IsNullOrEmpty(marker)) {
            File.AppendAllText(marker, "constructed\n");
        }
    }

    public override bool GatherHardwareIdentifiers() {
        if (Context == null) {
            throw new InvalidOperationException("No plugin context.");
        }
        ManifestV2.PLATFORM = new HardwareManifestProto.SanPlatformFields {
            PLATFORMMANUFACTURERSTR = Encoding.UTF8.GetString(Context.ReadVerifiedFile("data/manufacturer.txt"))
        };
        return true;
    }
}

using System.Diagnostics;
using HardwareManifestPlugin;
using paccor_scripts;

namespace paccor_scriptsTests {
    [Platform(Exclude = "Win")]
    public class ShellHelperTests {
        private string work = "";

        [SetUp]
        public void SetUp() {
            work = Directory.CreateTempSubdirectory("paccor-shell-tests-").FullName;
        }

        [TearDown]
        public void TearDown() {
            Directory.Delete(work, recursive: true);
        }

        private string Script(string name, string body) {
            string path = Path.Combine(work, name);
            File.WriteAllText(path, "#!/bin/bash\n" + body + "\n");
            return path;
        }

        [Test]
        public async Task SuccessKeepsStdoutAndStderr() {
            ShellResult result = await Script("ok.sh", "echo '{}' > \"$1\"; echo 'a warning' >&2").Bash();
            Assert.Multiple(() => {
                Assert.That(result.ExitCode, Is.EqualTo(0));
                Assert.That(result.StandardOutput.Trim(), Is.EqualTo("{}"));
                Assert.That(result.StandardError.Trim(), Is.EqualTo("a warning"));
            });
        }

        [Test]
        public async Task FailureCarriesTheScriptsReason() {
            ShellCommandException e = (await Assert.ThrowsAsync<ShellCommandException>(
                async () => await Script("fail.sh", "echo 'lshw not found' >&2; exit 1").Bash()))!;
            Assert.Multiple(() => {
                Assert.That(e.ExitCode, Is.EqualTo(1));
                Assert.That(e.Message, Does.Contain("lshw not found"));
            });
        }

        [Test]
        public async Task TimeoutStopsTheWholeProcessTree() {
            string pidFile = Path.Combine(work, "child.pid");
            string script = Script("hang.sh", $"sleep 60 & echo $! > '{pidFile}'; wait");
            Stopwatch watch = Stopwatch.StartNew();
            await Assert.ThrowsAsync<TimeoutException>(async () => await script.Bash(TimeSpan.FromSeconds(1)));
            Assert.That(watch.Elapsed, Is.LessThan(TimeSpan.FromSeconds(30)));
            int child = int.Parse(File.ReadAllText(pidFile).Trim());
            Assert.That(() => {
                try {
                    return Process.GetProcessById(child).HasExited;
                } catch (ArgumentException) {
                    return true; // Gone.
                }
            }, Is.True.After(5000, 100), "the background child was killed too");
        }

        [Test]
        public void ArgumentsWithSpacesAndQuotesArePassedIntact() {
            string odd = Path.Combine(work, "dir with \"quotes\" and spaces");
            Directory.CreateDirectory(odd);
            string script = Path.Combine(odd, "echo.sh");
            File.WriteAllText(script, "#!/bin/bash\necho \"$0\"\n");
            Assert.That(script.Bash().GetAwaiter().GetResult().StandardOutput.Trim(), Is.EqualTo(script));
        }
    }

    /// <summary>
    /// The plugin runs a private copy of its scripts, read through the host's context.
    /// </summary>
    [Platform(Include = "Linux")]
    public class PaccorComponentScriptsPluginTests {
        private sealed class FakeContext(string directory) : IPluginContext {
            public List<string> Reads { get; } = [];
            public string PluginDirectory => directory;
            public bool Verified => true;
            public string DigestAlgorithm => "";
            public IReadOnlyDictionary<string, string> FileDigests => new Dictionary<string, string>();
            public byte[] ReadVerifiedFile(string relativePath) {
                Reads.Add(relativePath);
                return File.ReadAllBytes(Path.Combine(directory, relativePath));
            }
        }

        [Test]
        public void RunsTheVerifiedCopyFromATemporaryDirectory() {
            string bundle = Directory.CreateTempSubdirectory("paccor-scripts-bundle-").FullName;
            try {
                Directory.CreateDirectory(Path.Combine(bundle, "scripts"));
                File.WriteAllText(Path.Combine(bundle, "scripts", "tcg_ccr.sh"),
                    "source \"$(dirname \"$0\")/json.sh\"; [ \"$(dirname \"$0\")\" != '" + bundle + "/scripts' ] && echo \"$MANIFEST\" > \"$1\"\n");
                File.WriteAllText(Path.Combine(bundle, "scripts", "json.sh"),
                    "MANIFEST='{\"PLATFORM\": {\"PLATFORMMANUFACTURERSTR\": \"Copied\"}}'\n");
                PaccorComponentScriptsPlugin plugin = new();
                FakeContext context = new(bundle);
                plugin.Initialize(context);

                Assert.That(plugin.GatherHardwareIdentifiers(), Is.True);
                Assert.That(plugin.ManifestV2.PLATFORM.PLATFORMMANUFACTURERSTR, Is.EqualTo("Copied"));
                Assert.That(context.Reads, Is.EquivalentTo(new[] { "scripts/tcg_ccr.sh", "scripts/json.sh" }));
            } finally {
                Directory.Delete(bundle, recursive: true);
            }
        }
    }
}

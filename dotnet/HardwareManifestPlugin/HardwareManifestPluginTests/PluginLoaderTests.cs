using System.Text.RegularExpressions;
using DirectorySbom;
using Org.BouncyCastle.Bcpg;
using SbomTestSupport;
using HardwareManifestPlugin;
using HardwareManifestPluginManager;

namespace HardwareManifestPluginTests {
    /// <summary>
    /// Loading plugin bundles under each SBOM policy, with fixture bundles signed by throwaway keys.
    /// </summary>
    [NonParallelizable]
    public class PluginLoaderTests {
        // The fixture is copied into bundles, not referenced, so the test host never loads it itself.
        private const string FixtureName = "fixture.plugin";
        private const string FixtureType = "TestPluginFixture.FixturePlugin";
        private static readonly string FixtureOutput = Path.Combine(AppContext.BaseDirectory, "fixture");
        private string root = "";
        private string plugins = "";
        private string trust = "";
        private string marker = "";

        [SetUp]
        public void SetUp() {
            root = Directory.CreateTempSubdirectory("paccor-plugin-tests-").FullName;
            plugins = Directory.CreateDirectory(Path.Combine(root, "plugins")).FullName;
            trust = Directory.CreateDirectory(Path.Combine(root, "trust")).FullName;
            marker = Path.Combine(root, "constructed.txt");
            Environment.SetEnvironmentVariable("PACCOR_FIXTURE_MARKER", marker);
        }

        [TearDown]
        public void TearDown() {
            Environment.SetEnvironmentVariable("PACCOR_FIXTURE_MARKER", null);
            try {
                Directory.Delete(root, recursive: true);
            } catch (Exception e) when (OperatingSystem.IsWindows() && e is UnauthorizedAccessException or IOException) {
                // A plugin loaded from its path (the unverified fallback) stays mapped, and on Windows locked, until the
                // test process exits. The directory is under the system temp directory.
                TestContext.Progress.WriteLine("Left " + root + ": " + e.Message);
            }
        }

        /// <summary>Copy the fixture plugin into plugins/<paramref name="directory"/>, write its SBOM and sign it.</summary>
        private string Bundle(PgpTestKeys? signer, string directory = "fixture", string name = FixtureName,
                              string entryAssembly = "TestPluginFixture.dll", IEnumerable<string>? digests = null,
                              IEnumerable<string>? exclude = null) {
            string bundle = Path.Combine(plugins, directory);
            foreach (string file in Directory.EnumerateFiles(FixtureOutput, "*", SearchOption.AllDirectories)) {
                string target = Path.Combine(bundle, Path.GetRelativePath(FixtureOutput, file));
                Directory.CreateDirectory(Path.GetDirectoryName(target)!);
                File.Copy(file, target);
            }
            DirectorySbomDocument sbom = SbomGenerator.Generate(bundle, new SbomMetadata(name, "1.0.0", "paccor tests",
                "pkg:nuget/TestPluginFixture@1.0.0", new Dictionary<string, string> {
                    [PluginSbomProperties.Name] = name,
                    [PluginSbomProperties.EntryAssembly] = entryAssembly,
                    [PluginSbomProperties.EntryType] = FixtureType,
                    [PluginSbomProperties.InterfaceVersion] = "2.2"
                }), digests, exclusions: new SbomExclusions(exclude ?? []));
            byte[] json = sbom.ToJson();
            string sbomPath = Path.Combine(bundle, DirectoryVerifier.DefaultSbomFileName);
            File.WriteAllBytes(sbomPath, json);
            if (signer != null) {
                File.WriteAllBytes(sbomPath + DirectoryVerifier.SignatureSuffix, signer.SignDetached(json));
            }
            return bundle;
        }

        private PluginLoadResult Load(SbomPolicy policy, SbomPolicy keyExpiry = SbomPolicy.INFORMATIONAL, params string[] names) {
            return HardwareManifestPluginManagerUtils.LoadPlugins(new PluginLoadOptions {
                Names = names.Length == 0 ? [FixtureName] : names,
                Policy = policy,
                KeyExpiry = keyExpiry,
                PluginsPath = plugins,
                TrustPath = trust
            });
        }

        private PgpTestKeys TrustedKeys(Func<PgpTestKeys>? create = null) {
            PgpTestKeys keys = (create ?? (() => PgpTestKeys.Create()))();
            keys.WritePublicKey(Path.Combine(trust, "test.asc"));
            return keys;
        }

        private static string Reasons(PluginLoadResult result) => string.Join(" | ", result.Missing.SelectMany(m => m.Reasons).Concat(result.Findings));

        [Test]
        public void SignedBundleLoadsFromVerifiedBytesAndReadsItsFilesThroughTheContext() {
            PgpTestKeys keys = TrustedKeys();
            Bundle(keys);

            PluginLoadResult result = Load(SbomPolicy.ENFORCED);

            Assert.That(result.Missing, Is.Empty, Reasons(result));
            LoadedPlugin loaded = result.Loaded.Single();
            Assert.Multiple(() => {
                Assert.That(loaded.Verified, Is.True);
                Assert.That(loaded.SignerFingerprint, Is.EqualTo(keys.Fingerprint));
                Assert.That(loaded.DigestAlgorithm, Is.EqualTo(DigestAlgorithms.Sha384));
                Assert.That(loaded.FileDigests.Keys, Does.Contain("data/manufacturer.txt"));
                Assert.That(loaded.Plugin.GatherHardwareIdentifiers(), Is.True);
                Assert.That(loaded.Plugin.ManifestV2.PLATFORM.PLATFORMMANUFACTURERSTR, Is.EqualTo("Fixture Manufacturer"));
                Assert.That(loaded.Plugin.GetType().Assembly.Location, Is.Empty, "loaded from bytes, not from the path");
            });
        }

        [TestCase(false, TestName = "SigningSubkeyWithUnhashedBackSignatureIsAccepted")]
        [TestCase(true, TestName = "SigningSubkeyWithHashedBackSignatureIsAccepted")]
        public void SigningSubkeyBoundToATrustedKeyIsAccepted(bool hashedBackSignature) {
            Bundle(TrustedKeys(() => PgpTestKeys.Create(signingSubkey: true, hashedBackSignature: hashedBackSignature)));
            PluginLoadResult result = Load(SbomPolicy.ENFORCED);
            Assert.That(result.Loaded.Single().Verified, Is.True, Reasons(result));
        }

        [TestCase("a-original.asc", "b-revoked.asc")]
        [TestCase("b-original.asc", "a-revoked.asc")]
        public void RevocationInAnotherCopyOfTheKeyCountsWhateverTheFileOrder(string originalFile, string revokedFile) {
            PgpTestKeys keys = PgpTestKeys.Create();
            keys.WritePublicKey(Path.Combine(trust, originalFile));
            keys.Revoke();
            keys.WritePublicKey(Path.Combine(trust, revokedFile));
            Bundle(keys);

            PluginLoadResult result = Load(SbomPolicy.ENFORCED);

            Assert.That(result.Loaded, Is.Empty);
            Assert.That(Reasons(result), Does.Contain("is revoked"));
        }

        [Test]
        public void EntryAssemblyThatIsNotAVerifiedFileIsNeverReportedVerified() {
            // Differs only in case: on a case-insensitive file system the path would still open.
            Bundle(TrustedKeys(), entryAssembly: "testpluginfixture.dll");

            PluginLoadResult enforced = Load(SbomPolicy.ENFORCED);
            Assert.That(enforced.Loaded, Is.Empty);
            Assert.That(Reasons(enforced), Does.Contain("is not one of the verified files"));

            // A case-sensitive file system has no such file; a case-insensitive one loads it, but never as verified.
            PluginLoadResult informational = Load(SbomPolicy.INFORMATIONAL);
            Assert.That(informational.Loaded.All(plugin => !plugin.Verified), Is.True);
        }

        [Test]
        public void MissingEntryAssemblyIsAReasonNotAnException() {
            // Under INFORMATIONAL the loader falls back to loading from the path; the dependency resolver throws for a
            // file that does not exist, which must not escape LoadPlugins.
            Bundle(TrustedKeys(), entryAssembly: "Missing.dll");
            PluginLoadResult result = null!;
            Assert.DoesNotThrow(() => result = Load(SbomPolicy.INFORMATIONAL));
            Assert.Multiple(() => {
                Assert.That(result.Loaded, Is.Empty);
                Assert.That(Reasons(result), Does.Contain("Missing.dll was not found"));
            });
        }

        [Test]
        public void AnAcceptedDigestMustActuallyBeVerified() {
            Bundle(TrustedKeys(), digests: [DigestAlgorithms.Sha256]);
            PluginLoadResult result = Load(SbomPolicy.ENFORCED);
            Assert.That(result.Loaded, Is.Empty);
            Assert.That(Reasons(result), Does.Contain("No accepted digest"));

            Assert.Throws<ArgumentException>(() => DirectoryVerifier.Verify(Path.Combine(plugins, "fixture"),
                OpenPgpTrustStore.Load(trust), new DirectoryVerificationOptions { AcceptedDigests = ["BLAKE3"] }));
        }

        [Test]
        public void ExcludedConfigurationMayChangeButExcludedCodeIsRejected() {
            string bundle = Bundle(TrustedKeys(), exclude: ["config/*.json"]);
            Directory.CreateDirectory(Path.Combine(bundle, "config"));
            File.WriteAllText(Path.Combine(bundle, "config", "settings.json"), "{}");
            Assert.That(Load(SbomPolicy.ENFORCED).Loaded, Has.Count.EqualTo(1));

            File.WriteAllText(Path.Combine(bundle, "config", "settings.json.dll"), "planted");
            Directory.CreateDirectory(Path.Combine(bundle, "config", "x"));
            File.WriteAllText(Path.Combine(bundle, "config", "evil.deps.json"), "{}");
            Assert.That(Reasons(Load(SbomPolicy.ENFORCED)), Does.Contain("matches a file that can run"));

            Assert.Throws<ArgumentException>(() => SbomGenerator.Generate(bundle, new SbomMetadata("x", "1", "y"),
                exclusions: new SbomExclusions(["*.dll"])));
        }

        [Test]
        public void UnrequestedBundleIsNotHashed() {
            string bundle = Bundle(TrustedKeys());
            DirectoryVerification result = DirectoryVerifier.Verify(bundle, OpenPgpTrustStore.Load(trust),
                new DirectoryVerificationOptions { VerifyFilesOf = _ => false });
            Assert.Multiple(() => {
                Assert.That(result.Skipped, Is.True);
                Assert.That(result.Files, Is.Empty);
                Assert.That(result.Sbom, Is.Not.Null);
            });
        }

        [Test]
        public void SbomChangedAfterSigningIsRejected() {
            string bundle = Bundle(TrustedKeys());
            string sbom = Path.Combine(bundle, DirectoryVerifier.DefaultSbomFileName);
            File.WriteAllText(sbom, File.ReadAllText(sbom).Replace("1.0.0", "1.0.1"));

            PluginLoadResult result = Load(SbomPolicy.ENFORCED);

            Assert.That(result.Loaded, Is.Empty);
            Assert.That(Reasons(result), Does.Contain("does not match the data"));
        }

        [Test]
        public void OddLengthDigestIsAReasonNotAnException() {
            string bundle = Bundle(null);
            string sbom = Path.Combine(bundle, DirectoryVerifier.DefaultSbomFileName);
            File.WriteAllText(sbom, Regex.Replace(File.ReadAllText(sbom), "(\"content\"\\s*:\\s*\"[0-9a-fA-F]+)[0-9a-fA-F]\"", "$1\"",
                RegexOptions.None, TimeSpan.FromSeconds(5)));

            PluginLoadResult result = null!;
            Assert.DoesNotThrow(() => result = Load(SbomPolicy.INFORMATIONAL));

            Assert.That(result.Loaded.Single().Verified, Is.False);
            Assert.That(Reasons(result) + string.Join(" | ", result.Loaded.SelectMany(loaded => loaded.Findings)), Does.Contain("is not hex"));
        }

        [Test]
        public void UnverifiedBundleStillReportsWhatItsSbomDeclares() {
            Bundle(null);

            LoadedPlugin loaded = Load(SbomPolicy.IGNORED).Loaded.Single();

            Assert.Multiple(() => {
                Assert.That(loaded.Verified, Is.False);
                Assert.That(loaded.Version, Is.EqualTo("1.0.0"));
                Assert.That(loaded.Supplier, Is.EqualTo("paccor tests"));
                Assert.That(loaded.SbomSerialNumber, Does.StartWith("urn:uuid:"));
                Assert.That(loaded.SignerFingerprint, Is.Null);
                Assert.That(loaded.SbomSha256, Is.Null);
            });
        }

        [Test]
        public void UnsignedOrUntrustedBundleIsRejected() {
            TrustedKeys();
            Bundle(PgpTestKeys.Create());
            Assert.That(Reasons(Load(SbomPolicy.ENFORCED)), Does.Contain("not from a trusted key"));

            Directory.Delete(Path.Combine(plugins, "fixture"), true);
            Bundle(null);
            Assert.That(Reasons(Load(SbomPolicy.ENFORCED)), Does.Contain("not signed"));
        }

        [Test]
        public void RevokedKeyIsRejected() {
            PgpTestKeys keys = PgpTestKeys.Create();
            keys.Revoke();
            keys.WritePublicKey(Path.Combine(trust, "revoked.asc"));
            Bundle(keys);

            PluginLoadResult result = Load(SbomPolicy.ENFORCED);

            Assert.That(result.Loaded, Is.Empty);
            Assert.That(Reasons(result), Does.Contain("is revoked"));
        }

        [Test]
        public void ExpiredKeyIsReportedByDefaultAndRejectedWhenEnforced() {
            Bundle(TrustedKeys(() => PgpTestKeys.Create(validSeconds: 60, createdAgo: TimeSpan.FromHours(1))));

            PluginLoadResult informational = Load(SbomPolicy.ENFORCED);
            Assert.That(informational.Loaded, Has.Count.EqualTo(1), Reasons(informational));

            PluginLoadResult enforced = Load(SbomPolicy.ENFORCED, keyExpiry: SbomPolicy.ENFORCED);
            Assert.That(enforced.Loaded, Is.Empty);
            Assert.That(Reasons(enforced), Does.Contain("expired"));
        }

        [Test]
        public void ModifiedFileIsRejectedWhenEnforcedAndReportedWhenInformational() {
            string bundle = Bundle(TrustedKeys());
            File.AppendAllText(Path.Combine(bundle, "data", "manufacturer.txt"), "!");

            PluginLoadResult enforced = Load(SbomPolicy.ENFORCED);
            Assert.That(enforced.Loaded, Is.Empty);
            Assert.That(Reasons(enforced), Does.Contain("SHA-384 of data/manufacturer.txt does not match"));

            PluginLoadResult informational = Load(SbomPolicy.INFORMATIONAL);
            LoadedPlugin loaded = informational.Loaded.Single();
            Assert.That(loaded.Verified, Is.False);
            Assert.That(loaded.Findings, Has.Some.Contains("does not match"));
        }

        [Test]
        public void ExtraAndMissingFilesAreRejected() {
            string bundle = Bundle(TrustedKeys());
            File.WriteAllText(Path.Combine(bundle, "planted.dll"), "not in the SBOM");
            Assert.That(Reasons(Load(SbomPolicy.ENFORCED)), Does.Contain("File is not in the SBOM: planted.dll"));

            File.Delete(Path.Combine(bundle, "planted.dll"));
            File.Delete(Path.Combine(bundle, "data", "manufacturer.txt"));
            Assert.That(Reasons(Load(SbomPolicy.ENFORCED)), Does.Contain("File in the SBOM is missing: data/manufacturer.txt"));
        }

        [Test]
        public void TwoBundlesDeclaringOneNameAreBothRejected() {
            PgpTestKeys keys = TrustedKeys();
            Bundle(keys, "first");
            Bundle(keys, "second");

            PluginLoadResult result = Load(SbomPolicy.ENFORCED);

            Assert.That(result.Loaded, Is.Empty);
            Assert.That(Reasons(result), Does.Contain("More than one bundle declares the plugin name"));
        }

        [Test]
        public void DeclaredNameMustMatchTheInstance() {
            Bundle(TrustedKeys(), name: "other.plugin");
            PluginLoadResult result = Load(SbomPolicy.ENFORCED, names: "other.plugin");
            Assert.That(result.Loaded, Is.Empty);
            Assert.That(Reasons(result), Does.Contain("reports the name fixture.plugin"));
        }

        [Test]
        public void UnrequestedBundleIsNeverConstructed() {
            Bundle(TrustedKeys());
            PluginLoadResult result = Load(SbomPolicy.ENFORCED, names: "something.else");
            Assert.That(result.Loaded, Is.Empty);
            Assert.That(File.Exists(marker), Is.False, "no code from an unrequested bundle runs");
        }

        [Test]
        public void FileChangedAfterLoadingIsNotReturned() {
            string bundle = Bundle(TrustedKeys());
            IHardwareManifestPlugin plugin = Load(SbomPolicy.ENFORCED).Loaded.Single().Plugin;
            File.WriteAllText(Path.Combine(bundle, "data", "manufacturer.txt"), "Swapped");
            Assert.Throws<InvalidDataException>(() => plugin.GatherHardwareIdentifiers());
        }

        [Test]
        public void LooseDllsLoadOnlyWhenNotEnforced() {
            foreach (string file in Directory.EnumerateFiles(FixtureOutput, "*.dll")) {
                File.Copy(file, Path.Combine(plugins, Path.GetFileName(file)));
            }

            PluginLoadResult ignored = Load(SbomPolicy.IGNORED);
            Assert.That(ignored.Loaded.Single().Verified, Is.False, Reasons(ignored));

            PluginLoadResult enforced = Load(SbomPolicy.ENFORCED);
            Assert.That(enforced.Loaded, Is.Empty);
            Assert.That(enforced.Findings, Has.Some.Contains("Loose plugin DLL ignored"));

        }

        [Test]
        public void ToolGeneratesAndVerifiesWithTheManagersChecks() {
            PgpTestKeys keys = TrustedKeys();
            string bundle = Bundle(null);
            File.Delete(Path.Combine(bundle, DirectoryVerifier.DefaultSbomFileName));

            Assert.That(PluginSbom.Program.Main(["generate", "--bundle", bundle, "--name", FixtureName,
                "--entry-assembly", "TestPluginFixture.dll", "--entry-type", FixtureType,
                "--version", "1.0.0", "--supplier", "paccor tests"]), Is.EqualTo(0));
            string sbom = Path.Combine(bundle, DirectoryVerifier.DefaultSbomFileName);
            Assert.That(PluginSbom.Program.Main(["verify", "--bundle", bundle, "--trust", trust]), Is.EqualTo(1), "not signed yet");

            File.WriteAllBytes(sbom + DirectoryVerifier.SignatureSuffix, keys.SignDetached(File.ReadAllBytes(sbom)));
            Assert.That(PluginSbom.Program.Main(["verify", "--bundle", bundle, "--trust", trust]), Is.EqualTo(0));
            Assert.That(Load(SbomPolicy.ENFORCED).Loaded, Has.Count.EqualTo(1));
        }

        [Test]
        public void ToolDeduplicatesDigestsAndRejectsRepeatedSingleOptions() {
            string bundle = Bundle(null);
            string[] common = ["--bundle", bundle, "--name", FixtureName, "--entry-assembly", "TestPluginFixture.dll",
                "--entry-type", FixtureType, "--version", "1.0.0", "--supplier", "paccor tests"];
            Assert.That(PluginSbom.Program.Main(["generate", .. common, "--digest", "SHA-384", "--digest", "SHA-384"]), Is.EqualTo(0));
            Assert.That(PluginSbom.Program.Main(["generate", .. common, "--digest", "MD5"]), Is.EqualTo(2));
            Assert.That(PluginSbom.Program.Main(["generate", .. common, "--name", "other"]), Is.EqualTo(2));
        }

        [Test]
        public void WeakSignatureHashIsRejected() {
            PgpTestKeys keys = TrustedKeys();
            string bundle = Bundle(keys);
            string sbom = Path.Combine(bundle, DirectoryVerifier.DefaultSbomFileName);
            File.WriteAllBytes(sbom + DirectoryVerifier.SignatureSuffix,
                keys.SignDetached(File.ReadAllBytes(sbom), HashAlgorithmTag.Sha1));
            Assert.That(Reasons(Load(SbomPolicy.ENFORCED)), Does.Contain("hash algorithm Sha1 is not accepted"));
        }
    }
}

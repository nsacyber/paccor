using DirectorySbom;
using HardwareManifestPlugin;
using Serilog;
using System.Reflection;

namespace HardwareManifestPluginManager {
    /// <summary>
    /// Loads hardware manifest plugins by name.
    /// <para>
    /// A plugin is distributed as a bundle: a directory under <c>plugins/</c> holding the plugin's files, a CycloneDX
    /// SBOM <c>plugin.cdx.json</c> that lists every file with its digests and declares the plugin's name, entry
    /// assembly and entry type, and a detached OpenPGP signature <c>plugin.cdx.json.asc</c>. A bundle is verified when
    /// the signature comes from a key in <c>trust/</c> and every file matches the SBOM exactly; there is no list of
    /// allowed plugins, so any publisher whose key the operator trusts can ship one.
    /// </para>
    /// <para>
    /// Verification proves who published a plugin and that its files are unchanged. It is not a sandbox: a plugin
    /// runs with the host's privileges. <c>plugins/</c> and <c>trust/</c> must be writable only by the owner of the host.
    /// </para>
    /// </summary>
    public class HardwareManifestPluginManagerUtils {
        private static readonly ILogger Log = Serilog.Log.ForContext<HardwareManifestPluginManagerUtils>();

#pragma warning disable CS8604 // Possible null reference argument.
        public static readonly string PluginsPath = Path.Combine(Path.GetDirectoryName(Environment.ProcessPath), "plugins");
        public static readonly string TrustPath = Path.Combine(Path.GetDirectoryName(Environment.ProcessPath), "trust");
#pragma warning restore CS8604 // Possible null reference argument.

        /// <summary>
        /// Load plugins by name. Kept for existing callers: <paramref name="sbomExpected"/> true means
        /// <see cref="SbomPolicy.ENFORCED"/>, false means <see cref="SbomPolicy.IGNORED"/>. Names that were loaded are
        /// removed from <paramref name="names"/>.
        /// </summary>
        public static List<IHardwareManifestPlugin> LoadPlugins(List<string> names, bool sbomExpected) {
            PluginLoadResult result = LoadPlugins(new PluginLoadOptions {
                Names = [.. names],
                Policy = sbomExpected ? SbomPolicy.ENFORCED : SbomPolicy.IGNORED
            });
            foreach (LoadedPlugin loaded in result.Loaded) {
                names.Remove(loaded.Name);
            }
            return [.. result.Loaded.Select(loaded => loaded.Plugin)];
        }

        /// <summary>
        /// Load the requested plugins under the given policy. A requested name that was not loaded is returned in
        /// <see cref="PluginLoadResult.Missing"/> with the reasons; whether that is fatal is the caller's decision.
        /// </summary>
        public static PluginLoadResult LoadPlugins(PluginLoadOptions options) {
            HashSet<string> requested = new(options.Names, StringComparer.Ordinal);
            List<string> findings = [];
            Dictionary<string, List<string>> reasons = requested.ToDictionary(name => name, _ => new List<string>(), StringComparer.Ordinal);
            Dictionary<string, List<Candidate>> candidates = new(StringComparer.Ordinal);
            List<string> legacyBundles = [];

            if (!Directory.Exists(options.PluginsPath)) {
                findings.Add("Plugin directory not found: " + options.PluginsPath);
            } else {
                OpenPgpTrustStore trust = options.Policy == SbomPolicy.IGNORED
                    ? OpenPgpTrustStore.FromKeyRings([])
                    : OpenPgpTrustStore.Load(options.TrustPath);
                foreach (string bundle in Directory.EnumerateDirectories(options.PluginsPath).Order(StringComparer.Ordinal)) {
                    if (!InspectBundle(bundle, options, trust, requested, candidates, findings)) {
                        legacyBundles.Add(bundle);
                    }
                }
                if (options.Policy == SbomPolicy.ENFORCED) {
                    foreach (string dll in Directory.EnumerateFiles(options.PluginsPath, "*.dll").Order(StringComparer.Ordinal)) {
                        findings.Add("Loose plugin DLL ignored because SBOM verification is enforced: " + dll);
                    }
                }
            }

            List<LoadedPlugin> loaded = [];
            foreach (string name in options.Names.Distinct()) {
                if (!candidates.TryGetValue(name, out List<Candidate>? found) || found.Count == 0) {
                    continue;
                }
                if (found.Count > 1) {
                    string message = "More than one bundle declares the plugin name " + name + ": "
                                     + string.Join(", ", found.Select(c => c.Directory)) + ".";
                    reasons[name].Add(message);
                    if (options.Policy == SbomPolicy.ENFORCED) {
                        continue; // Reject both: this blocks impersonation without an allowlist.
                    }
                    findings.Add(message);
                }
                Candidate chosen = found.FirstOrDefault(c => c.Verification?.Ok == true) ?? found[0];
                TryLoad(chosen, name, options, loaded, reasons[name]);
            }

            // Loose DLLs: the loader used before bundles, for names no bundle provided.
            if (options.Policy != SbomPolicy.ENFORCED && Directory.Exists(options.PluginsPath)) {
                List<string> remaining = [.. options.Names.Distinct().Where(name => loaded.All(l => l.Name != name))];
                if (remaining.Count > 0) {
                    loaded.AddRange(LoadLooseDlls(options, remaining, legacyBundles, findings));
                }
            }

            List<MissingPlugin> missing = [.. options.Names.Distinct()
                .Where(name => loaded.All(l => l.Name != name))
                .Select(name => new MissingPlugin(name, reasons[name].Count > 0 ? reasons[name] : ["No plugin with this name was found in " + options.PluginsPath + "."]))];
            foreach (MissingPlugin plugin in missing) {
                Log.Warning("Hardware manifest plugin {Name} was not loaded: {Reasons}", plugin.Name, string.Join(" ", plugin.Reasons));
            }
            foreach (string finding in findings) {
                Log.Warning("{Finding}", finding);
            }
            List<LoadedPlugin> ordered = [.. options.Names.Distinct().SelectMany(name => loaded.Where(l => l.Name == name).Take(1))];
            return new PluginLoadResult(ordered, missing, findings);
        }

        /// <summary>A bundle that declares (or, unverified, provides) a requested name.</summary>
        /// <param name="Sbom">The bundle's SBOM, verified or (under IGNORED) only parsed.</param>
        private sealed record Candidate(string Directory, DirectoryVerification? Verification, DirectorySbomDocument Sbom, string EntryAssembly, string EntryType);

        /// <returns>False if the bundle has no usable SBOM, so its DLLs may be searched the legacy way (not under ENFORCED).</returns>
        private static bool InspectBundle(string bundle, PluginLoadOptions options, OpenPgpTrustStore trust, HashSet<string> requested,
                                          Dictionary<string, List<Candidate>> candidates, List<string> findings) {
            DirectoryVerification? verification = null;
            DirectorySbomDocument? sbom = null;
            if (options.Policy == SbomPolicy.IGNORED) {
                string sbomPath = Path.Combine(bundle, DirectoryVerifier.DefaultSbomFileName);
                try {
                    sbom = File.Exists(sbomPath) ? DirectorySbomDocument.Parse(File.ReadAllBytes(sbomPath)) : null;
                } catch (SbomFormatException) {
                    sbom = null;
                }
            } else {
                verification = DirectoryVerifier.Verify(bundle, trust, new DirectoryVerificationOptions {
                    AcceptedDigests = options.AcceptedDigests,
                    KeyExpiry = options.KeyExpiry,
                    ContinueAfterSignatureFailure = options.Policy == SbomPolicy.INFORMATIONAL,
                    // Hash only bundles that declare a requested plugin; keep only assemblies, which load from memory.
                    VerifyFilesOf = parsed => requested.Contains(parsed.Properties.GetValueOrDefault(PluginSbomProperties.Name) ?? ""),
                    RetainContent = path => path.EndsWith(".dll", StringComparison.OrdinalIgnoreCase)
                });
                sbom = verification.Sbom;
            }

            if (sbom == null) {
                if (verification != null) {
                    findings.Add("Bundle " + bundle + " was not verified: " + string.Join(" ", verification.Failures));
                }
                // No readable SBOM: unless ENFORCED, the bundle's DLLs are searched the legacy way if a name is still missing.
                return false;
            }

            string? name = sbom.Properties.GetValueOrDefault(PluginSbomProperties.Name);
            string? entryAssembly = sbom.Properties.GetValueOrDefault(PluginSbomProperties.EntryAssembly);
            string? entryType = sbom.Properties.GetValueOrDefault(PluginSbomProperties.EntryType);
            if (string.IsNullOrEmpty(name) || string.IsNullOrEmpty(entryAssembly) || string.IsNullOrEmpty(entryType)
                || !DirectorySbomDocument.IsSafeRelativePath(entryAssembly)) {
                findings.Add("Bundle " + bundle + " SBOM does not declare " + PluginSbomProperties.Name + ", "
                             + PluginSbomProperties.EntryAssembly + " and " + PluginSbomProperties.EntryType + ".");
                return false;
            }
            if (!requested.Contains(name)) {
                Log.Debug("Bundle {Bundle} declares {Name}, which was not requested; nothing was loaded from it.", bundle, name);
                return true;
            }
            if (!candidates.TryGetValue(name, out List<Candidate>? list)) {
                candidates[name] = list = [];
            }
            list.Add(new Candidate(bundle, verification, sbom, entryAssembly, entryType));
            return true;
        }

        private static void TryLoad(Candidate candidate, string name, PluginLoadOptions options, List<LoadedPlugin> loaded, List<string> reasons) {
            DirectoryVerification? verification = candidate.Verification;
            string entryRelative = candidate.EntryAssembly;
            VerifiedFile? entryFile = verification?.Files.GetValueOrDefault(entryRelative);
            List<string> bundleFindings = [.. verification?.Failures ?? []];
            if (verification?.Ok == true && entryFile == null) {
                // A passing SBOM that does not list the entry assembly (or names it with different case) must not fall
                // back to loading a file from its path.
                bundleFindings.Add("The entry assembly " + entryRelative + " is not one of the verified files.");
            }
            bool verified = verification?.Ok == true && entryFile != null;
            if (!verified && options.Policy == SbomPolicy.ENFORCED) {
                reasons.Add("Bundle " + candidate.Directory + " was not verified: " + string.Join(" ", bundleFindings));
                return;
            }
            try {
                PluginContext context;
                Assembly assembly;
                string entryPath = DirectoryInventory.FullPath(candidate.Directory, entryRelative);
                if (verification != null && entryFile != null) {
                    // Verified (or, under INFORMATIONAL, checked) bundle: load the bytes that were hashed.
                    context = verified
                        ? PluginContext.ForVerified(candidate.Directory, verification, options.AcceptedDigests)
                        : PluginContext.ForUnverified(candidate.Directory);
                    VerifiedBundleLoadContext loadContext = new(entryPath, verification.Files, context);
                    assembly = loadContext.LoadVerified(entryRelative);
                } else {
                    // The unverified path loads from disk. Check the file first: the dependency resolver throws for a
                    // missing assembly (for example a name that differs only in case on a case-sensitive file system).
                    if (!File.Exists(entryPath)) {
                        reasons.Add("The entry assembly " + entryRelative + " was not found in " + candidate.Directory + ".");
                        return;
                    }
                    context = PluginContext.ForUnverified(candidate.Directory);
                    assembly = new PluginLoadContext(entryPath).LoadFromAssemblyPath(entryPath);
                }

                Type type = assembly.GetType(candidate.EntryType, throwOnError: true)!;
                if (!typeof(IHardwareManifestPlugin).IsAssignableFrom(type)) {
                    reasons.Add("Entry type " + candidate.EntryType + " in " + candidate.Directory + " does not implement IHardwareManifestPlugin.");
                    return;
                }
                IHardwareManifestPlugin plugin = (IHardwareManifestPlugin)Activator.CreateInstance(type)!;
                if (plugin.Name != name) {
                    reasons.Add("The plugin in " + candidate.Directory + " reports the name " + plugin.Name + ", but its SBOM declares " + name + ".");
                    return;
                }
                plugin.Initialize(context);

                DirectorySbomDocument sbom = candidate.Sbom;
                LoadedPlugin result = new(plugin, name, candidate.Directory, context.Verified, sbom.ComponentVersion, sbom.Supplier,
                    verification?.Signature?.SignerFingerprint, sbom.SerialNumber, verification?.SbomSha256,
                    context.DigestAlgorithm, context.FileDigests, bundleFindings);
                loaded.Add(result);
                // Routine detail: the host decides what to show from the returned LoadedPlugin. Problems are warnings.
                Log.Debug("Loaded hardware manifest plugin {Name} {Version} from {Directory}; verified: {Verified}, signer: {Signer}, SBOM {Serial} (SHA-256 {SbomSha256}).",
                    name, result.Version ?? "?", candidate.Directory, verified, result.SignerFingerprint ?? "none", result.SbomSerialNumber ?? "none", result.SbomSha256 ?? "none");
                foreach (string finding in bundleFindings) {
                    Log.Warning("Plugin {Name} loaded although SBOM verification would reject it: {Finding}", name, finding);
                }
            } catch (Exception e) when (e is IOException or BadImageFormatException or TypeLoadException
                                            or MissingMethodException or TargetInvocationException or InvalidDataException
                                            // AssemblyDependencyResolver: the plugin's .deps.json cannot be resolved.
                                            or InvalidOperationException) {
                reasons.Add("The plugin in " + candidate.Directory + " could not be loaded: " + e.Message);
            }
        }

        /// <summary>
        /// The loader used before bundles: every DLL directly in <c>plugins/</c>, and every DLL in bundles that have no
        /// readable SBOM, is searched for types whose instances report a requested name.
        /// </summary>
        private static List<LoadedPlugin> LoadLooseDlls(PluginLoadOptions options, List<string> names, List<string> legacyBundles, List<string> findings) {
            List<LoadedPlugin> loaded = [];
            IEnumerable<string> dlls = Directory.EnumerateFiles(options.PluginsPath, "*.dll")
                .Concat(legacyBundles.SelectMany(bundle => Directory.EnumerateFiles(bundle, "*.dll")))
                .Order(StringComparer.Ordinal);
            foreach (string dll in dlls) {
                if (names.Count == 0) {
                    break;
                }
                string fullPath = Path.GetFullPath(dll);
                IEnumerable<Type> types;
                try {
                    Assembly assembly = new PluginLoadContext(fullPath).LoadFromAssemblyPath(fullPath);
                    types = GetLoadableTypes(assembly);
                } catch (Exception e) when (e is IOException or BadImageFormatException or InvalidOperationException) {
                    findings.Add("Could not load " + fullPath + ": " + e.Message);
                    continue;
                }
                foreach (Type type in types.Where(t => typeof(IHardwareManifestPlugin).IsAssignableFrom(t) && !t.IsAbstract && !t.IsInterface)) {
                    IHardwareManifestPlugin? plugin;
                    try {
                        plugin = Activator.CreateInstance(type) as IHardwareManifestPlugin;
                    } catch (Exception e) when (e is TargetInvocationException or MissingMethodException) {
                        findings.Add("Could not construct " + type.FullName + " from " + fullPath + ": " + e.Message);
                        continue;
                    }
                    if (plugin == null || !names.Remove(plugin.Name)) {
                        Log.Warning("{Dll} provides plugin {Name}, which was not requested.", fullPath, plugin?.Name);
                        continue;
                    }
                    string directory = Path.GetDirectoryName(fullPath)!;
                    PluginContext context = PluginContext.ForUnverified(directory);
                    plugin.Initialize(context);
                    string finding = "Plugin " + plugin.Name + " was loaded from " + fullPath + " without SBOM verification.";
                    if (options.Policy == SbomPolicy.INFORMATIONAL) {
                        findings.Add(finding);
                    }
                    loaded.Add(new LoadedPlugin(plugin, plugin.Name, fullPath, false, null, null, null, null, null, "",
                        new Dictionary<string, string>(), options.Policy == SbomPolicy.INFORMATIONAL ? [finding] : []));
                    Log.Debug("Loaded hardware manifest plugin {Name} from {Dll} without SBOM verification.", plugin.Name, fullPath);
                    break;
                }
            }
            return loaded;
        }

        /// <summary>One DLL whose types cannot all be loaded does not stop the others.</summary>
        private static IEnumerable<Type> GetLoadableTypes(Assembly assembly) {
            try {
                return assembly.GetTypes();
            } catch (ReflectionTypeLoadException e) {
                Log.Warning("Some types in {Assembly} could not be loaded: {Message}", assembly.FullName, e.Message);
                return e.Types.Where(t => t != null)!;
            }
        }
    }
}

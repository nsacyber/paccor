using DirectorySbom;
using HardwareManifestPlugin;
using System.Reflection;
using System.Runtime.Loader;

namespace HardwareManifestPluginManager {
    /// <summary>
    /// Loads a verified bundle's assemblies from the bytes that were hashed, never from their paths, so a file swapped
    /// after verification cannot be loaded. Dependencies resolve through the bundle's .deps.json and must be verified
    /// files. Assemblies the host shares with plugins (the plugin contract and what it references) come from the
    /// default context so that types like <see cref="IHardwareManifestPlugin"/> are the host's.
    /// </summary>
    internal sealed class VerifiedBundleLoadContext : AssemblyLoadContext {
        private static readonly Lazy<HashSet<string>> SharedAssemblyNames = new(ComputeSharedAssemblyNames);

        private readonly AssemblyDependencyResolver resolver;
        private readonly IReadOnlyDictionary<string, VerifiedFile> files;
        private readonly PluginContext context;

        internal VerifiedBundleLoadContext(string entryAssemblyPath, IReadOnlyDictionary<string, VerifiedFile> files, PluginContext context)
            : base(name: "plugin:" + Path.GetFileName(context.PluginDirectory), isCollectible: false) {
            resolver = new AssemblyDependencyResolver(entryAssemblyPath);
            this.files = files;
            this.context = context;
        }

        internal Assembly LoadVerified(string relativePath) {
            byte[] content = files[relativePath].Content;
            if (content.Length == 0) {
                throw new FileLoadException("The verified bytes of " + relativePath + " were not kept; only .dll files load from memory.");
            }
            return LoadFromStream(new MemoryStream(content, writable: false));
        }

        protected override Assembly? Load(AssemblyName assemblyName) {
            if (assemblyName.Name == null || SharedAssemblyNames.Value.Contains(assemblyName.Name)) {
                return null;
            }
            string? path = resolver.ResolveAssemblyToPath(assemblyName);
            if (path == null) {
                return null;
            }
            string relative = Path.GetRelativePath(context.PluginDirectory, Path.GetFullPath(path)).Replace(Path.DirectorySeparatorChar, '/');
            if (!files.ContainsKey(relative)) {
                throw new FileLoadException("Dependency " + assemblyName.Name + " resolves outside the verified plugin files: " + path);
            }
            return LoadVerified(relative);
        }

        protected override IntPtr LoadUnmanagedDll(string unmanagedDllName) {
            string? path = resolver.ResolveUnmanagedDllToPath(unmanagedDllName);
            if (path == null) {
                return IntPtr.Zero;
            }
            // Native libraries load from a path: re-hash immediately before loading.
            if (!context.IsVerifiedFile(path) || !context.StillMatches(path)) {
                throw new FileLoadException("Native library " + unmanagedDllName + " is not a verified plugin file or changed after verification: " + path);
            }
            return LoadUnmanagedDllFromPath(path);
        }

        private static HashSet<string> ComputeSharedAssemblyNames() {
            HashSet<string> names = new(StringComparer.OrdinalIgnoreCase);
            Queue<Assembly> pending = new([typeof(IHardwareManifestPlugin).Assembly]);
            while (pending.TryDequeue(out Assembly? assembly)) {
                if (assembly.GetName().Name is not { } name || !names.Add(name)) {
                    continue;
                }
                foreach (AssemblyName reference in assembly.GetReferencedAssemblies()) {
                    try {
                        pending.Enqueue(Default.LoadFromAssemblyName(reference));
                    } catch (Exception e) when (e is FileNotFoundException or FileLoadException or BadImageFormatException) {
                        if (reference.Name != null) {
                            names.Add(reference.Name);
                        }
                    }
                }
            }
            return names;
        }
    }
}

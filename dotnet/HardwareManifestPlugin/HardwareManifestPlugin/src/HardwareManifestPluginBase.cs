using HardwareManifestProto;

namespace HardwareManifestPlugin {
    public abstract class HardwareManifestPluginBase : IHardwareManifestPlugin {
        public string Name {
            get;
            protected set;
        } = "";

        public string Description {
            get;
            protected set;
        } = "";

        public bool CollectsV2HardwareInformation {
            get;
            protected set;
        } = false;

        [Obsolete]
        public bool CollectsV3HardwareInformation {
            get;
            protected set;
        } = false;

        public ManifestV2 ManifestV2 {
            get;
            protected set;
        } = new();

        public abstract bool GatherHardwareIdentifiers();

        public bool GatherHardwareIdentifiers(string[] args) {
            return GatherHardwareIdentifiers();
        }

        public virtual bool SupportsComponentEvidence => false;

        public virtual IReadOnlyList<ComponentEvidence> GatherComponentEvidence(byte[] nonce) {
            return [];
        }

        /// <summary>
        /// The context the host passed to <see cref="Initialize"/>, or null when the plugin was constructed directly.
        /// </summary>
        protected IPluginContext? Context {
            get;
            private set;
        }

        public virtual void Initialize(IPluginContext context) {
            Context = context;
        }
    }
}

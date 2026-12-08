namespace DirectorySbom;

/// <summary>
/// How a verification outcome affects acceptance. Modeled on paccor's ValidityPolicy.
/// </summary>
public enum SbomPolicy {
    /// <summary>The check is not run (or its outcome is not consulted).</summary>
    IGNORED,
    /// <summary>The check runs and a failure is reported, but does not reject.</summary>
    INFORMATIONAL,
    /// <summary>A failure rejects.</summary>
    ENFORCED
}

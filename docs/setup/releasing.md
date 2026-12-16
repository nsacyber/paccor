# Releasing

paccor's GitHub release leads. Every release carries paccor's distributions. The component class registry (CCR) CLIs,
the plugins and the .NET libraries keep their own versions, and a version is built only for the first release it ships
with: bumping a version is what releases it. Nothing reaches Maven Central or NuGet until you have tested the release,
approved the Publish workflow, and published what it uploaded in the Central Portal and on nuget.org.

## Each release

1. Bump paccor's version, and the version of each CCR CLI, plugin and library that changed. A component whose version
   did not change is not built again.
2. Push the tag, `v<paccor version>`, and publish a GitHub release for it.
3. Approve **Release Assets** in `production`, once, for all its waiting jobs.
4. Test the assets attached to the release.
5. Run **Publish** with the tag. Read the preview in the run's summary, then approve `publish`.
6. With `USER_MANAGED`, publish the validated deployment at
   [central.sonatype.com/publishing/deployments](https://central.sonatype.com/publishing/deployments).
7. Promote the `paccor-<tag>` staging group on nuget.org.

## What gets released

Nothing in the workflows, the release tool or the Gradle build lists the .NET projects. Each project says what it is,
and `dotnet/Release.proj` reports it (`dotnet msbuild dotnet/Release.proj -t:ReleaseInfo -getTargetResult:ReleaseInfo`
lists them, without restoring or building):

| Kind | How a project declares it | Released as |
| --- | --- | --- |
| Plugin | sets `PluginBundleName` (see `dotnet/PluginBundle.targets`) | its NuGet package, with every packable project it references, directly or not |
| Library | `<PaccorRelease>library</PaccorRelease>` | its NuGet package, packed with the other libraries |
| CCR CLI | `<PaccorRelease>cli</PaccorRelease>` and `<PaccorCliPackageName>` | Gradle's zip, deb and rpm, named after `PaccorCliPackageName` and the project's `Version` |

To release a new plugin, library or CLI, add the property to its project; to stop releasing one, remove it. The
properties are read by `dotnet/Directory.Build.targets`.

## The flow

1. **Release.** Create the tag and publish the GitHub release. The **Release Assets** workflow (`release.yml`) runs and
   waits for your approval in the `production` environment. Approve all waiting jobs at once in the run's review
   dialog. The workflow then:
     - builds paccor's distributions and keeps the signed Maven Central bundle in the run for 90 days;
     - builds each CCR CLI, plugin and library whose version is not yet on nuget.org or attached to an earlier
       release (`release-ccr.yml`, `release-plugins.yml` and `release-libraries.yml`, called from `release.yml`);
     - signs everything, attaches it with its signed SBOM, and removes superseded versions from the release;
     - writes the release's Downloads section: the newest version of every product, grouped, with its SHA-256, size,
       SBOM and signature, linking to the release that first carried it.
2. **Test.** Download the assets from the release and test them. Nothing is published yet.
3. **Publish.** Run the **Publish** workflow (`publish.yml`) with the tag. Its preview job writes what the run will
   publish to the run's summary: the Maven Central bundle and publishing type, and every NuGet package version not yet
   on nuget.org or staged. The preview fails, and nothing is published, if the bundle is gone or a package has no signed SBOM;
   if there is nothing to publish, no approval is requested. Read the summary, approve the `publish` environment, and
   the workflow:
     - uploads the Maven Central bundle from step 1 to the Central Portal and waits for validation. With
       `USER_MANAGED` (the default) the validated deployment waits for you to publish it at
       [central.sonatype.com/publishing/deployments](https://central.sonatype.com/publishing/deployments); with
       `AUTOMATIC` the workflow publishes it;
     - checks the release key against the fingerprint in `SECURITY.md`, verifies every NuGet package on the release
       that is not yet on nuget.org or staged against its signed SBOM, and stages them with their symbol packages in
       the nuget.org staging group `paccor-<tag>`, using nuget.org trusted publishing
       ([staged publishing](https://devblogs.microsoft.com/dotnet/nuget-staged-publishing/)). Each staged package is
       recorded in the release description.

   Maven Central goes first. If it fails, nothing is staged on NuGet.
4. **Go live.** Publish the validated deployment in the Central Portal, and promote the staging group on nuget.org,
   signed in with two-factor authentication. A promoted NuGet version can never be deleted or pushed again, only
   unlisted. Staged packages expire if they are not promoted.

### Running again

Every step checks what is already done, so "Re-run failed jobs", or a new run for the same tag, continues where the last
run stopped:

- A paccor version already on Maven Central is not uploaded again.
- The Central Portal deployment is recorded in the release description. A pending, validated or published deployment is
  reused, so a version never has two deployments; a failed one is dropped and the bundle uploaded again.
- NuGet package versions already on nuget.org, or staged by an earlier run, are skipped. If a staged package expired
  before you promoted it, remove its name from the `<!-- paccor:nuget-staged=... -->` line in the release description
  and run Publish again.

GitHub asks for the environment's approval again on a re-run.

Publish runs the release tool, the Maven Central script, the SBOM verifier and the `SECURITY.md` fingerprint from the
branch you run it from (normally `main`), not from the tag, so a fix to them on `main` applies to a release already made.

Rerunning **Release Assets** for a tag (from the Actions tab, with the tag) rebuilds the distributions and replaces their
assets. CLI and package versions attached to an earlier release, or already on nuget.org, are not attached again.

### Running a component workflow by hand

`release-ccr.yml`, `release-plugins.yml` and `release-libraries.yml` can still be run on their own, for example to rebuild
one plugin. Name what to build (`ALL`, or for example `SmbiosCli` or `paccor.smbios`; a name that is not a CLI or
plugin project fails the run) and give the tag of the release to attach to. A version already attached to another release, or already on
nuget.org, is left out. The plugin and library workflows can also build without attaching, for testing; their packages
are then kept as the run's artifacts.

## One-time setup

### GitHub

- **Environment `production`** (exists): required reviewer, and the signing secrets `GPG_PRIVATE_KEY` and
  `GPG_PASSPHRASE`. The Maven publication is signed with the same key, in memory.
- **Environment `publish`:**
    - Required reviewers: you. Allow tags matching `v*` only, under deployment branches and tags.
    - Secrets `CENTRAL_TOKEN_USERNAME` and `CENTRAL_TOKEN_PASSWORD`: a Central Portal user token, generated at
      [central.sonatype.com/usertoken](https://central.sonatype.com/usertoken) with an expiry date. The workflow derives
      the Bearer header from the two; store nothing else. Generate a new token before it expires.
    - Variable `NUGET_USER`: your nuget.org profile name (not your email address).

### nuget.org

The `paccor.*` packages are owned by the `paccor` nuget.org organization. Sign in as an administrator of that
organization, open **Trusted Publishing** under your account, and add a GitHub Actions policy:

| Field | Value |
| --- | --- |
| Policy owner | `paccor` (the organization, so the policy covers every package it owns) |
| Repository owner | `nsacyber` (GitHub) |
| Repository | `paccor` (GitHub: `nsacyber/paccor`) |
| Workflow file | `publish.yml` |
| Environment | `publish` |
| Scopes | stage packages only |

With only the stage scope, the workflow cannot publish a package directly: every version waits for you to promote it.

Set the `publish` environment's `NUGET_USER` variable to the profile name of the account that created the policy (not
its email address). The policy stays active only while that account is a member of the organization; if it leaves,
create the policy again from another administrator and change `NUGET_USER`. Only a job running in the `publish`
environment of `publish.yml` can get a key, and each key lasts one hour. A policy for a private repository is active for
7 days until its first publish.

### Maven Central

The `io.github.nsacyber.paccor` namespace is verified, and the release key is published to a key server
(`keyserver.ubuntu.com`, `keys.openpgp.org` or `pgp.mit.edu`), as Central requires.

## Publishing to Maven Central by hand

The `sonatype` repository in `gradle/publishing.gradle` still works for a manual upload through the OSSRH Staging API
compatibility service. Set `signing.keyId`, `signing.password`, `signing.secretKeyRingFile`, `sonatypeUsername` and
`sonatypePassword` (the Central Portal user token) in `gradle.properties`, run
`./gradlew clean release signMavenJavaPublication publishAllPublicationsToSonatypeRepository`, then move the staging
repository to the Portal with `POST /manual/upload/defaultRepository/io.github.nsacyber.paccor` from the same machine.
`./gradlew centralBundle` builds the bundle the Publish workflow uploads, in `build/central-bundle/`.

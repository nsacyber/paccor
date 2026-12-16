#!/usr/bin/env python3
"""Release bookkeeping for paccor's GitHub releases, used by the release and publish workflows.

Commands (GITHUB_REPOSITORY names the repository; GH_TOKEN or GITHUB_TOKEN authenticates):
  select cli|plugins|libraries [NAME...]
                                 the projects to build for the names given (project names, package IDs or paths; ALL
                                 or nothing for every one), written to GITHUB_OUTPUT (or printed): tools= for CLIs,
                                 projects= and libraries= for plugins, projects= and sbom_projects= for libraries
  plan --tag TAG                 which CCR CLIs, plugins and libraries have a version not released yet; writes
                                 ccr=, plugins= and libraries= to GITHUB_OUTPUT (or prints them)
  filter --tag TAG DIR           delete from DIR every artifact already released, with its SBOM and signature: a file
                                 attached to another release, or a NuGet package version already on nuget.org
  prune --tag TAG                delete from the release every superseded version of a package or CLI it carries
  describe --tag TAG [--build-run ID]
                                 write the release's Downloads section, grouped by product, from the assets of all
                                 releases; record the build run the publish workflow takes the Maven bundle from
  marker get|set|add --tag TAG NAME [VALUE]
                                 read or record a value kept in the release description; add appends to a
                                 comma-separated list
  nuget-pending --tag TAG DIR    download the release's NuGet packages whose version is neither on nuget.org nor staged
                                 by an earlier run, with their symbol packages, SBOMs and signatures; prints how many
                                 packages
  preview --tag TAG [--maven-central] [--nuget] [--publishing-type TYPE]
                                 what the Publish workflow would do for the targets named, written to the job summary
                                 (or printed); writes work=true|false to GITHUB_OUTPUT, and fails if something the
                                 publish needs is missing
Add --dry-run to print instead of changing anything.
"""

import argparse
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from functools import lru_cache
from pathlib import Path

API = "https://api.github.com"
NUGET_INDEX = "https://api.nuget.org/v3-flatcontainer/{id}/index.json"
MAVEN_POM = "https://repo1.maven.org/maven2/io/github/nsacyber/paccor/paccor/{version}/paccor-{version}.pom"
CENTRAL_DEPLOYMENTS = "https://central.sonatype.com/publishing/deployments"
# The release-description marker listing the .nupkg files the Publish workflow staged on nuget.org.
NUGET_STAGED = "nuget-staged"

SBOM = ".cdx.json"
SIGNATURE = ".cdx.json.asc"
ARTIFACT_SUFFIXES = (".nupkg", ".snupkg", ".zip", ".deb", ".rpm")

NUPKG = re.compile(r"^(?P<id>.+?)\.(?P<version>\d+(?:\.\d+)+(?:-[0-9A-Za-z.-]+)?)\.(?P<ext>s?nupkg)$")
CCR_ZIP = re.compile(r"^(?P<id>paccor-[a-z]+-cli)-(?P<version>\d[^-]*)-(?P<kind>linux-x64|win-x64)\.zip$")
CCR_DEB = re.compile(r"^(?P<id>paccor-[a-z]+-cli)_(?P<version>[^_]+)_(?P<kind>[a-z0-9]+)\.deb$")
CCR_RPM = re.compile(r"^(?P<id>paccor-[a-z]+-cli)-(?P<version>\d[^-]*?)\.(?P<kind>x86_64|aarch64)\.rpm$")
PACCOR_DIST = re.compile(r"^paccor[._-]\d")

RELEASE_PROJ = Path(__file__).resolve().parents[2] / "dotnet" / "Release.proj"

DOWNLOADS_START = "<!-- paccor:downloads:start -->"
DOWNLOADS_END = "<!-- paccor:downloads:end -->"
MARKER = re.compile(r"^<!-- paccor:(?P<name>[a-z-]+)=(?P<value>[^ ]*) -->$", re.M)


def fail(message):
    print(message, file=sys.stderr)
    sys.exit(1)


# GitHub and nuget.org

def repository():
    return os.environ.get("GITHUB_REPOSITORY") or fail("GITHUB_REPOSITORY is required")


def github(method, path, body=None):
    """Call the GitHub REST API; returns the parsed JSON (None for an empty response) and the response headers."""
    url = path if path.startswith("http") else API + path
    request = urllib.request.Request(url, method=method, data=None if body is None else json.dumps(body).encode())
    request.add_header("Accept", "application/vnd.github+json")
    request.add_header("X-GitHub-Api-Version", "2022-11-28")
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    if token:
        request.add_header("Authorization", "Bearer " + token)
    with urllib.request.urlopen(request) as response:
        data = response.read()
        return (json.loads(data) if data else None), response.headers


def github_pages(path):
    items = []
    url = API + path
    while url:
        page, headers = github("GET", url)
        items.extend(page)
        match = re.search(r'<([^>]+)>;\s*rel="next"', headers.get("Link", ""))
        url = match.group(1) if match else None
    return items


@lru_cache(maxsize=None)
def releases():
    """Every release, newest first; drafts other than the one being released are left out where it matters."""
    return github_pages(f"/repos/{repository()}/releases?per_page=100")


def release(tag):
    found = [r for r in releases() if r["tag_name"] == tag]
    return found[0] if found else fail(f"No GitHub release for tag {tag}.")


def assets_elsewhere(tag):
    """Names of the assets attached to releases other than tag's."""
    return {a["name"] for r in releases() if r["tag_name"] != tag for a in r["assets"]}


@lru_cache(maxsize=None)
def nuget_versions(package_id):
    try:
        with urllib.request.urlopen(NUGET_INDEX.format(id=package_id.lower())) as response:
            return frozenset(json.load(response)["versions"])
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return frozenset()
        raise


def on_nuget(package_id, version):
    return version.lower() in nuget_versions(package_id)


# Names and versions

def version_key(version):
    return tuple(int(n) for n in re.findall(r"\d+", version))


def artifact_of(name):
    """The artifact a release file belongs to: itself, or the artifact an SBOM or signature describes."""
    for suffix in (SIGNATURE, SBOM):
        if name.endswith(suffix):
            return name[: -len(suffix)]
    return name


def product(name):
    """(group, product key, version) of an artifact name, or None for paccor's own distributions and other files."""
    for pattern, group in ((NUPKG, None), (CCR_ZIP, "ccr"), (CCR_DEB, "ccr"), (CCR_RPM, "ccr")):
        match = pattern.match(name)
        if match:
            if group is None:
                package_id = match.group("id")
                group = "plugins" if package_id.lower() in plugin_package_ids() else "libraries"
                key = (package_id.lower(), match.group("ext"))
            else:
                key = (match.group("id"), name.rsplit(".", 1)[-1], match.group("kind"))
            return group, key, match.group("version")
    return None


@lru_cache(maxsize=None)
def projects():
    """Every .NET project, as dotnet/Release.proj reports it, with paths relative to the working directory."""
    out = subprocess.run(["dotnet", "msbuild", str(RELEASE_PROJ), "-t:ReleaseInfo", "-getTargetResult:ReleaseInfo",
                          "-nologo", "-nodeReuse:false"], check=True, capture_output=True, text=True).stdout
    found = json.loads(out)["TargetResults"]["ReleaseInfo"]["Items"]
    for project in found:
        project["Path"] = os.path.relpath(project["Identity"])
        project["References"] = [os.path.relpath(r) for r in project["References"].split(";") if r]
    return sorted(found, key=lambda p: p["Path"])


def of_kind(kind):
    return [p for p in projects() if p["Kind"] == kind]


def bundled_libraries(plugins):
    """The packable projects the plugins reference, directly or through each other: packed and released with them."""
    by_path = {p["Path"]: p for p in projects()}
    found = {}
    pending = [r for plugin in plugins for r in plugin["References"]]
    while pending:
        project = by_path.get(pending.pop())
        if project and project["Path"] not in found and project["IsPackable"] == "true":
            found[project["Path"]] = project
            pending.extend(project["References"])
    return sorted(found.values(), key=lambda p: p["Path"])


@lru_cache(maxsize=None)
def plugin_package_ids():
    """Package IDs of the plugins and the libraries released with them, lower case: listed as plugins."""
    plugins = of_kind("plugin")
    return frozenset(p["PackageId"].lower() for p in plugins + bundled_libraries(plugins))


def choose(kind, names):
    """The projects of a kind the names pick: project names, package IDs or paths; ALL or none for every one."""
    candidates = of_kind(kind)
    if not names or names == ["ALL"]:
        return candidates
    chosen = []
    for name in names:
        match = [p for p in candidates if name.lower() in
                 (p["ProjectName"].lower(), p["PackageId"].lower(), os.path.normpath(p["Path"]).lower())]
        if not match:
            fail(f"No {kind} named {name}. Known: " + ", ".join(p["PackageId"] or p["ProjectName"] for p in candidates))
        chosen += [p for p in match if p not in chosen]
    return chosen


def write_outputs(lines, dry_run):
    output = os.environ.get("GITHUB_OUTPUT")
    if output and not dry_run:
        with open(output, "a") as f:
            f.write("\n".join(lines) + "\n")
    print("\n".join(lines))


# Commands

def select(args):
    if args.kind == "cli":
        lines = ["tools=" + " ".join(p["ProjectName"] for p in choose("cli", args.names))]
    elif args.kind == "plugins":
        plugins = choose("plugin", args.names)
        lines = ["projects=" + " ".join(p["Path"] for p in plugins),
                 "libraries=" + " ".join(p["Path"] for p in bundled_libraries(plugins))]
    else:
        libraries = choose("library", args.names)
        lines = ["projects=" + " ".join(p["Path"] for p in libraries),
                 # A tool's package carries its .deps.json; a library's SBOM takes it from the project's build.
                 "sbom_projects=" + " ".join(p["Path"] for p in libraries if p["PackAsTool"] != "true")]
    write_outputs(lines, args.dry_run)


def plan(args):
    elsewhere = assets_elsewhere(args.tag)

    def new_package(project):
        package_id, version = project["PackageId"], project["PackageVersion"]
        return f"{package_id}.{version}.nupkg" not in elsewhere and not on_nuget(package_id, version)

    ccr = [p["ProjectName"] for p in of_kind("cli")
           if f"{p['CliPackageName']}-{p['Version']}-linux-x64.zip" not in elsewhere]
    plugins = [p["PackageId"] for p in of_kind("plugin") if new_package(p)]
    # The libraries are packed together, so a package's SBOM can name the others it depends on; filter then keeps the
    # new ones.
    libraries = "true" if any(new_package(p) for p in of_kind("library")) else ""
    write_outputs([f"ccr={' '.join(ccr)}", f"plugins={' '.join(plugins)}", f"libraries={libraries}"], args.dry_run)


def remove(path, dry_run):
    print(("Would remove " if dry_run else "Removing ") + path.name)
    if not dry_run:
        path.unlink()


def filter_dir(args):
    elsewhere = assets_elsewhere(args.tag)
    directory = Path(args.dir)
    for artifact in sorted(p for p in directory.iterdir() if p.name.endswith(ARTIFACT_SUFFIXES)):
        match = NUPKG.match(artifact.name)
        released = artifact.name in elsewhere or (match and on_nuget(match.group("id"), match.group("version")))
        if released:
            for path in (artifact, Path(str(artifact) + SBOM), Path(str(artifact) + SIGNATURE)):
                if path.exists():
                    remove(path, args.dry_run)


def prune(args):
    assets = release(args.tag)["assets"]
    newest = {}
    for asset in assets:
        found = product(asset["name"])
        if found:
            _, key, version = found
            if key not in newest or version_key(version) > version_key(newest[key]):
                newest[key] = version
    for asset in assets:
        found = product(artifact_of(asset["name"]))
        if found and found[1] in newest and found[2] != newest[found[1]]:
            print(("Would delete " if args.dry_run else "Deleting ") + asset["name"])
            if not args.dry_run:
                github("DELETE", f"/repos/{repository()}/releases/assets/{asset['id']}")


def markers(body):
    return {m.group("name"): m.group("value") for m in MARKER.finditer(body or "")}


def with_marker(body, name, value):
    line = f"<!-- paccor:{name}={value} -->"
    pattern = re.compile(rf"^<!-- paccor:{re.escape(name)}=[^ ]* -->$", re.M)
    if pattern.search(body):
        return pattern.sub(line, body)
    return body.rstrip("\n") + "\n\n" + line + "\n"


def update_body(tag, body, dry_run):
    if dry_run:
        print(body)
        return
    github("PATCH", f"/repos/{repository()}/releases/{release(tag)['id']}", {"body": body})


def link(asset):
    return f"[{asset['name']}]({asset['browser_download_url']})"


def sbom_cell(asset, by_name):
    sbom = by_name.get(asset["name"] + SBOM)
    signature = by_name.get(asset["name"] + SIGNATURE)
    parts = []
    if sbom:
        parts.append(f"[SBOM]({sbom['browser_download_url']})")
    if signature:
        parts.append(f"[signature]({signature['browser_download_url']})")
    return " · ".join(parts) or "—"


def digest(asset):
    value = asset.get("digest") or ""
    return f"`{value.split(':', 1)[1]}`" if value.startswith("sha256:") else "—"


def downloads(tag):
    """The Downloads section: this release's distributions, then the newest version of every CLI and package."""
    current = release(tag)
    by_name = {}
    newest = {}
    # Newest release first, the release being described ahead of all, so equal versions come from it.
    ordered = [current] + [r for r in releases() if r["tag_name"] != tag and not r["draft"]]
    for rel in ordered:
        for asset in rel["assets"]:
            by_name.setdefault(asset["name"], dict(asset, release=rel))
            found = product(asset["name"])
            if found:
                group, key, version = found
                if key not in newest or version_key(version) > version_key(newest[key][2]):
                    newest[key] = (group, rel, version, asset["name"])
    base = f"https://github.com/{repository()}"

    def name_cell(asset):
        rel = asset["release"]
        origin = "" if rel["tag_name"] == tag else f" ([{rel['tag_name']}]({rel['html_url']}))"
        return link(asset) + origin

    lines = [DOWNLOADS_START, "## Downloads", ""]
    key_asset = by_name.get("paccor-public-key.asc")
    lines.append("Each file has a CycloneDX SBOM and the SBOM's signature beside it, signed with the "
                 + (f"[release key]({key_asset['browser_download_url']})" if key_asset else "release key")
                 + f" (fingerprint in [SECURITY.md]({base}/blob/{tag}/SECURITY.md)). SHA-256 digests and sizes are "
                 + "GitHub's. Packages unchanged in this release link to the release that first carried them.")
    lines.append("")

    distributions = sorted((a for a in current["assets"] if PACCOR_DIST.match(a["name"])
                            and a["name"].endswith(ARTIFACT_SUFFIXES)), key=lambda a: a["name"])
    if distributions:
        lines += [f"### paccor {tag.lstrip('v')}", "", "| File | SHA-256 | Bytes | SBOM |", "| :--- | :--- | ---: | :--- |"]
        lines += [f"| {link(a)} | {digest(a)} | {a['size']} | {sbom_cell(a, by_name)} |" for a in distributions]
        lines.append("")

    titles = {"ccr": "Component class registry CLIs", "plugins": "Plugins (NuGet)",
              "libraries": "Libraries and tools (NuGet)"}
    for group, title in titles.items():
        rows = sorted((name for key, (g, _, _, name) in newest.items() if g == group and not name.endswith(".snupkg")),
                      key=str.lower)
        if not rows:
            continue
        nuget = group != "ccr"
        lines += [f"### {title}", ""]
        lines.append("| File | SHA-256 | Bytes | SBOM |" + (" Symbols |" if nuget else ""))
        lines.append("| :--- | :--- | ---: | :--- |" + (" :--- |" if nuget else ""))
        for name in rows:
            asset = by_name[name]
            row = f"| {name_cell(asset)} | {digest(asset)} | {asset['size']} | {sbom_cell(asset, by_name)} |"
            if nuget:
                symbols = by_name.get(name[: -len(".nupkg")] + ".snupkg")
                row += (f" [snupkg]({symbols['browser_download_url']}) ({sbom_cell(symbols, by_name)}) |"
                        if symbols else " — |")
            lines.append(row)
        lines.append("")
    lines.append(DOWNLOADS_END)
    return "\n".join(lines)


def describe(args):
    body = release(args.tag)["body"] or ""
    section = downloads(args.tag)
    pattern = re.compile(re.escape(DOWNLOADS_START) + r".*?" + re.escape(DOWNLOADS_END), re.S)
    if pattern.search(body):
        body = pattern.sub(lambda _: section, body)
    else:
        kept = MARKER.sub("", body).rstrip("\n")
        state = "\n".join(m.group(0) for m in MARKER.finditer(body))
        body = (kept + "\n\n" if kept else "") + section + "\n" + ("\n" + state + "\n" if state else "")
    if args.build_run:
        body = with_marker(body, "build-run", args.build_run)
    update_body(args.tag, body, args.dry_run)


def marker(args):
    body = release(args.tag)["body"] or ""
    current = markers(body).get(args.name)
    if args.action == "get":
        if current:
            print(current)
        return
    if args.value is None:
        fail(f"marker {args.action} needs a value")
    value = args.value
    if args.action == "add":
        items = current.split(",") if current else []
        value = ",".join(items if value in items else items + [value])
    update_body(args.tag, with_marker(body, args.name, value), args.dry_run)


def staged(body):
    """The .nupkg files an earlier Publish run staged on nuget.org."""
    value = markers(body).get(NUGET_STAGED)
    return frozenset(value.split(",")) if value else frozenset()


def unpublished_packages(assets):
    """(name, package ID, version) of each NuGet package among assets whose version is not on nuget.org."""
    unpublished = []
    for name in sorted(assets):
        match = NUPKG.match(name)
        if match and match.group("ext") == "nupkg" and not on_nuget(match.group("id"), match.group("version")):
            unpublished.append((name, match.group("id"), match.group("version")))
    return unpublished


def symbols_of(name):
    return name[: -len(".nupkg")] + ".snupkg"


def nuget_pending(args):
    directory = Path(args.dir)
    directory.mkdir(parents=True, exist_ok=True)
    current = release(args.tag)
    assets = {a["name"]: a for a in current["assets"]}
    done = staged(current["body"])
    pending = [p for p in unpublished_packages(assets) if p[0] not in done]
    for name, _, _ in pending:
        symbols = symbols_of(name)
        for file_name in (name, name + SBOM, name + SIGNATURE, symbols, symbols + SBOM, symbols + SIGNATURE):
            if file_name in assets:
                print(("Would download " if args.dry_run else "Downloading ") + file_name, file=sys.stderr)
                if not args.dry_run:
                    urllib.request.urlretrieve(assets[file_name]["browser_download_url"], directory / file_name)
    print(len(pending))


def on_maven_central(version):
    try:
        with urllib.request.urlopen(urllib.request.Request(MAVEN_POM.format(version=version), method="HEAD")):
            return True
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return False
        raise


def bundle_artifact(run):
    """The maven-central-bundle artifact a build run kept, or None if the run or the artifact is gone."""
    try:
        found, _ = github("GET", f"/repos/{repository()}/actions/runs/{run}/artifacts?name=maven-central-bundle")
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None
        raise
    artifacts = [a for a in found["artifacts"] if not a["expired"]]
    return artifacts[0] if artifacts else None


def preview_maven(tag, body, publishing_type, problems):
    version = tag.removeprefix("v")
    lines = ["### Maven Central", ""]
    if on_maven_central(version):
        return lines + [f"paccor {version} is already on Maven Central. Nothing to do."], False
    recorded = markers(body).get("maven-central-deployment")
    run = markers(body).get("build-run")
    artifact = bundle_artifact(run) if run else None
    run_link = f"[{run}](https://github.com/{repository()}/actions/runs/{run})" if run else None
    if recorded:
        lines.append(f"Continues deployment `{recorded}`, recorded by an earlier run; its state is checked once the "
                     "run is approved. If that deployment failed, it is dropped and the bundle uploaded again.")
        if not artifact:
            lines.append("")
            lines.append("**Warning:** the build run's bundle is no longer available, so a failed deployment cannot "
                         f"be replaced. Run Release Assets for {tag} first if it failed.")
    elif artifact:
        lines.append(f"Uploads `paccor-{version}-central-bundle.zip` ({artifact['size_in_bytes']:,} bytes, from build "
                     f"run {run_link}, kept until {artifact['expires_at'][:10]}) as **{publishing_type}**.")
    else:
        why = f"build run {run_link} no longer holds it" if run else "the release description names no build run"
        problems.append(f"No Maven Central bundle for paccor {version}: {why}. Run Release Assets for {tag}.")
        lines.append(f"**Cannot publish:** {why}. Run Release Assets for {tag}.")
        return lines, True
    if publishing_type == "USER_MANAGED":
        lines += ["", f"The validated deployment then waits for you to publish it at {CENTRAL_DEPLOYMENTS}."]
    else:
        lines += ["", "The validated deployment is then published to Maven Central."]
    return lines, True


def preview_nuget(tag, assets, body, problems):
    lines = ["### NuGet", ""]
    unpublished = unpublished_packages(assets)
    if not unpublished:
        return lines + ["Every NuGet package on the release is already on nuget.org. Nothing to do."], False
    done = staged(body)
    waiting = [p for p in unpublished if p[0] in done]
    pending = [p for p in unpublished if p[0] not in done]
    if waiting:
        lines += ["Staged by an earlier run, waiting for you to promote on nuget.org: "
                  + ", ".join(f"{package_id} {version}" for _, package_id, version in waiting) + ". If one expired "
                  f"before you promoted it, remove its name from the `{NUGET_STAGED}` marker in the release "
                  "description and run Publish again.", ""]
    if not pending:
        return lines + ["Nothing new to stage."], False
    count = f"{len(pending)} package" + ("" if len(pending) == 1 else "s")
    lines += [f"Stages {count}, with symbols, in the staging group `{staging_group(tag)}` on nuget.org. Nothing "
              "goes live until you promote the group on nuget.org.", "",
              "| Package | Version | Symbols | SBOM·signature |", "| --- | --- | --- | --- |"]
    for name, package_id, version in pending:
        files = [name]
        symbols = symbols_of(name)
        if symbols in assets:
            files.append(symbols)
        missing = [f + suffix for f in files for suffix in (SBOM, SIGNATURE) if f + suffix not in assets]
        problems += [f"{m} is not on the release; {name} cannot be verified." for m in missing]
        lines.append(f"| {link(assets[name])} | {version} | {'yes' if symbols in assets else 'no'} | "
                     f"{'missing ' + ', '.join(missing) if missing else 'yes'} |")
    return lines, True


def staging_group(tag):
    return f"paccor-{tag}"


def preview(args):
    current = release(args.tag)
    assets = {a["name"]: a for a in current["assets"]}
    problems = []
    sections = []
    work = False
    if args.maven_central:
        lines, needed = preview_maven(args.tag, current["body"] or "", args.publishing_type, problems)
        sections.append(lines)
        work |= needed
    if args.nuget:
        lines, needed = preview_nuget(args.tag, assets, current["body"] or "", problems)
        sections.append(lines)
        work |= needed
    summary = [f"## Publishing {args.tag}", ""]
    for lines in sections:
        summary += lines + [""]
    if problems:
        summary.append("**Not publishing:** " + " ".join(problems))
    elif not work:
        summary.append("Nothing to publish, so no approval is requested.")
    else:
        summary.append("Approve the `publish` environment to go ahead.")
    text = "\n".join(summary) + "\n"
    summary_file = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_file:
        with open(summary_file, "a") as f:
            f.write(text)
    print(text)
    output = os.environ.get("GITHUB_OUTPUT")
    if output and not args.dry_run:
        with open(output, "a") as f:
            f.write(f"work={'true' if work and not problems else 'false'}\n")
    if problems:
        fail("\n".join(problems))


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--dry-run", action="store_true", help="print instead of changing anything")
    commands = parser.add_subparsers(dest="command", required=True)
    chooser = commands.add_parser("select")
    chooser.add_argument("kind", choices=("cli", "plugins", "libraries"))
    chooser.add_argument("names", nargs="*")
    for name in ("plan", "filter", "prune", "describe", "marker", "nuget-pending", "preview"):
        command = commands.add_parser(name)
        command.add_argument("--tag", required=True)
        if name in ("filter", "nuget-pending"):
            command.add_argument("dir")
        if name == "describe":
            command.add_argument("--build-run")
        if name == "marker":
            command.add_argument("action", choices=("get", "set", "add"))
            command.add_argument("name")
            command.add_argument("value", nargs="?")
        if name == "preview":
            command.add_argument("--maven-central", action="store_true", help="preview the Maven Central upload")
            command.add_argument("--nuget", action="store_true", help="preview the NuGet pushes")
            command.add_argument("--publishing-type", choices=("USER_MANAGED", "AUTOMATIC"), default="USER_MANAGED")
    args = parser.parse_args()
    {"select": select, "plan": plan, "filter": filter_dir, "prune": prune, "describe": describe, "marker": marker,
     "nuget-pending": nuget_pending, "preview": preview}[args.command](args)


if __name__ == "__main__":
    main()

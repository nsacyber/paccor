#!/bin/bash
# Make, sign and verify a CycloneDX SBOM for every release artifact in a directory, then fail if any artifact is left
# without a signed SBOM. Run from the repository root after the artifacts are final (packages already signed), so the
# recorded artifact digests are those of the files that are published.
#
# Each SBOM records the artifact's digest, an inventory of its contents, and what the contents are made of: CycloneDX
# SBOMs inside the artifact (the Java runtime SBOM lib/paccor.cdx.json, each tool's TOOL.cdx.json, each plugin bundle's
# plugin.cdx.json) are linked, and .deps.json files add their NuGet packages. Generation fails if any code is left of
# unknown provenance (--require-complete): described by none of those and not declared with SBOM_FIRST_PARTY.
#
# Usage: .github/scripts/dist-sboms.sh DIR NAME VERSION
#   NAME, VERSION  product name and version recorded for archives; rpm, deb and NuGet packages use their own name and
#                  version from the package metadata.
# Environment:
#   GPG_KEY_ID            signing key (already imported)
#   GPG_PASSPHRASE_FILE   file holding the key's passphrase
#   SBOM_SUPPLIER         supplier, producer and SBOM author recorded in each SBOM (default: NSA Cybersecurity Directorate)
#   SBOM_LICENSE          SPDX license expression of the artifacts (default: Apache-2.0); NuGet packages use their .nuspec's
#   SBOM_PURL             package URL of archives (default: pkg:github/OWNER/REPO@VERSION from GITHUB_REPOSITORY)
#   SBOM_FIRST_PARTY      whitespace-separated patterns of code the artifacts provide themselves (scripts, the paccor jar)
#   SBOM_NAME_FROM_FILE   "true" to take an archive's name and version from a file name NAME-VERSION-RUNTIME.zip, for a
#                         directory of several products (the CCR CLI release)
#   SBOM_PROJECTS         whitespace-separated .csproj files of the library packages in DIR, built in Release. A library
#                         package carries no .deps.json, so its SBOM takes the dependency graph from the one the project
#                         was built with.
set -euo pipefail

dir="$1"
name="$2"
version="$3"
supplier="${SBOM_SUPPLIER:-NSA Cybersecurity Directorate}"
license="${SBOM_LICENSE:-Apache-2.0}"
owner="${GITHUB_REPOSITORY:-nsacyber/paccor}"
owner="${owner%%/*}"
: "${GPG_KEY_ID:?GPG_KEY_ID is required}"
: "${GPG_PASSPHRASE_FILE:?GPG_PASSPHRASE_FILE is required}"

firstParty=()
for pattern in ${SBOM_FIRST_PARTY:-}; do
    firstParty+=(--first-party "$pattern")
done

# NuGet package ID -> the .deps.json its project was built with.
declare -A depsJson=()
for project in ${SBOM_PROJECTS:-}; do
    properties=$(dotnet msbuild "$project" -getProperty:PackageId -getProperty:TargetPath -p:Configuration=Release)
    packageId=$(jq -r '.Properties.PackageId' <<< "$properties")
    targetPath=$(jq -r '.Properties.TargetPath' <<< "$properties")
    deps="${targetPath%.*}.deps.json"
    if [ ! -f "$deps" ]; then
        echo "No .deps.json for $project at $deps: build it in Release first." >&2
        exit 1
    fi
    depsJson["$packageId"]="$deps"
done

project=dotnet/Sbom/DistSbom/DistSbom.csproj
dotnet build "$project" -c Release --nologo -v q
tool=(dotnet run --project "$project" -c Release --no-build --)

trust=$(mktemp -d)
gpg --armor --export "$GPG_KEY_ID" > "$trust/release.asc"

shopt -s nullglob
for artifact in "$dir"/*.{zip,jar,rpm,deb,nupkg,snupkg,msi,tar.gz,tgz}; do
    artifact=$(cd "$(dirname "$artifact")" && pwd)/$(basename "$artifact")
    artifactName="$name"
    artifactVersion="$version"
    artifactLicense="$license"
    type=application
    contents=()
    graph=()
    purl=()
    if [ -n "${SBOM_PURL:-}" ]; then
        purl=(--purl "$SBOM_PURL")
    elif [ -n "${GITHUB_REPOSITORY:-}" ]; then
        purl=(--purl "pkg:github/$GITHUB_REPOSITORY@$version")
    fi

    case "$artifact" in
        *.deb)
            extracted=$(mktemp -d)
            dpkg-deb -x "$artifact" "$extracted"
            contents=(--contents "$extracted")
            artifactName=$(dpkg-deb -f "$artifact" Package)
            artifactVersion=$(dpkg-deb -f "$artifact" Version)
            purl=(--purl "pkg:deb/$owner/$artifactName@$artifactVersion?arch=$(dpkg-deb -f "$artifact" Architecture)")
            ;;
        *.rpm)
            extracted=$(mktemp -d)
            (cd "$extracted" && rpm2cpio "$artifact" | cpio -idm --quiet)
            contents=(--contents "$extracted")
            artifactName=$(rpm -qp --qf '%{NAME}' "$artifact" 2>/dev/null)
            artifactVersion=$(rpm -qp --qf '%{VERSION}-%{RELEASE}' "$artifact" 2>/dev/null)
            purl=(--purl "pkg:rpm/$owner/$artifactName@$artifactVersion?arch=$(rpm -qp --qf '%{ARCH}' "$artifact" 2>/dev/null)")
            ;;
        *.nupkg|*.snupkg)
            nuspec=$(unzip -p "$artifact" '*.nuspec')
            artifactName=$(printf "%s" "$nuspec" | sed -n 's:.*<id>\(.*\)</id>.*:\1:p' | head -1)
            artifactVersion=$(printf "%s" "$nuspec" | sed -n 's:.*<version>\(.*\)</version>.*:\1:p' | head -1)
            nuspecLicense=$(printf "%s" "$nuspec" | sed -n 's:.*<license type="expression">\(.*\)</license>.*:\1:p' | head -1)
            artifactLicense="${nuspecLicense:-$license}"
            type=library
            purl=(--purl "pkg:nuget/$artifactName@$artifactVersion")
            if [ -n "${depsJson[$artifactName]:-}" ]; then
                graph=(--deps-json "${depsJson[$artifactName]}")
            fi
            ;;
        *.zip)
            if [ "${SBOM_NAME_FROM_FILE:-}" = "true" ]; then
                base=$(basename "$artifact" .zip)
                if [[ "$base" =~ ^(.+)-([0-9][^-]*)-([a-z]+-[a-z0-9]+)$ ]]; then
                    artifactName="${BASH_REMATCH[1]}"
                    artifactVersion="${BASH_REMATCH[2]}"
                    purl=(--purl "pkg:generic/$artifactName@$artifactVersion?platform=${BASH_REMATCH[3]}")
                fi
            fi
            ;;
    esac

    "${tool[@]}" generate --artifact "$artifact" --name "$artifactName" --version "$artifactVersion" \
        --supplier "$supplier" --license "$artifactLicense" --type "$type" "${purl[@]}" "${contents[@]}" "${graph[@]}" \
        "${firstParty[@]}" --require-complete
    gpg --batch --yes --pinentry-mode loopback --passphrase-file "$GPG_PASSPHRASE_FILE" --local-user "$GPG_KEY_ID" \
        --digest-algo SHA512 --armor --detach-sign --output "$artifact.cdx.json.asc" "$artifact.cdx.json"
    "${tool[@]}" verify --artifact "$artifact" --trust "$trust" --key-expiry enforced "${contents[@]}"
done

"${tool[@]}" check --dir "$dir"

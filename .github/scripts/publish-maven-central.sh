#!/bin/bash
# Publish the Maven Central bundle a release build made, through the Central Portal Publisher API. Run by the Publish
# workflow from the repository root. Safe to run again: it picks up where an earlier run stopped.
#
#   1. A version already on Maven Central is done.
#   2. A deployment recorded in the release description (marker maven-central-deployment) is reused unless it failed:
#      the run waits for its validation and, for AUTOMATIC, publishes it. A failed one is dropped and replaced.
#   3. Otherwise the bundle is taken from the release build run (marker build-run), uploaded, recorded, and validated.
#      USER_MANAGED stops there, for you to publish it in the Central Portal; AUTOMATIC publishes it.
#
# Environment:
#   TAG                       the release tag, v<version>
#   PUBLISHING_TYPE           USER_MANAGED or AUTOMATIC
#   CENTRAL_TOKEN_USERNAME    Central Portal user token name
#   CENTRAL_TOKEN_PASSWORD    Central Portal user token password
#   GH_TOKEN, GITHUB_REPOSITORY, RUNNER_TEMP   as GitHub Actions sets them
set -euo pipefail

: "${TAG:?TAG is required}"
: "${CENTRAL_TOKEN_USERNAME:?CENTRAL_TOKEN_USERNAME is required (publish environment secret)}"
: "${CENTRAL_TOKEN_PASSWORD:?CENTRAL_TOKEN_PASSWORD is required (publish environment secret)}"
publishing_type="${PUBLISHING_TYPE:-USER_MANAGED}"
case "$publishing_type" in USER_MANAGED|AUTOMATIC) ;; *) echo "Unknown publishing type $publishing_type" >&2; exit 1 ;; esac

version="${TAG#v}"
coordinates="io/github/nsacyber/paccor/paccor/$version/paccor-$version.pom"
portal=https://central.sonatype.com/api/v1/publisher
bearer=$(printf '%s:%s' "$CENTRAL_TOKEN_USERNAME" "$CENTRAL_TOKEN_PASSWORD" | base64 -w 0)
# GitHub masks the two secrets but not values made from them: mask the header's token too.
echo "::add-mask::$bearer"
auth="Authorization: Bearer $bearer"
tool=(python3 .github/scripts/release_tool.py)
deployments=https://central.sonatype.com/publishing/deployments

if curl -sSfI "https://repo1.maven.org/maven2/$coordinates" > /dev/null 2>&1; then
    echo "paccor $version is already on Maven Central."
    exit 0
fi

# The deployment's state and errors as JSON; nothing if the Portal does not know it.
status() {
    curl -sS --fail-with-body -X POST -H "$auth" "$portal/status?id=$1" 2> /dev/null || true
}

publish() {
    echo "Publishing deployment $1."
    curl -sS --fail-with-body -X POST -H "$auth" "$portal/deployment/$1"
}

# The deploymentState field of a status response; nothing if it cannot be read.
state_of() {
    jq -r '.deploymentState // empty' <<< "$1" 2> /dev/null || true
}

# Wait until the deployment reaches the state this run asks for.
await() {
    local id="$1" json state requested=false
    for _ in $(seq 1 180); do
        json=$(status "$id")
        state=$(state_of "$json")
        echo "Deployment $id: ${state:-unknown}"
        case "$state" in
            VALIDATED)
                if [ "$publishing_type" = USER_MANAGED ]; then
                    echo "Validated. Review and publish paccor $version at $deployments"
                    return 0
                fi
                # A USER_MANAGED deployment published by an AUTOMATIC run. An AUTOMATIC upload publishes itself and
                # may already have moved on, so a refused request is not an error.
                if [ "$requested" = false ]; then
                    publish "$id" || true
                    requested=true
                fi
                ;;
            PUBLISHING|PUBLISHED)
                echo "paccor $version is $state on Maven Central; it can take a while to appear in search."
                return 0
                ;;
            FAILED)
                jq '.errors' <<< "$json" >&2 || true
                return 1
                ;;
        esac
        sleep 10
    done
    echo "Deployment $id did not finish within 30 minutes; check $deployments" >&2
    return 1
}

recorded=$("${tool[@]}" marker get --tag "$TAG" maven-central-deployment)
if [ -n "$recorded" ]; then
    state=$(state_of "$(status "$recorded")")
    case "$state" in
        PENDING|VALIDATING|VALIDATED|PUBLISHING|PUBLISHED)
            echo "Continuing with deployment $recorded ($state)."
            await "$recorded"
            exit $?
            ;;
        FAILED)
            echo "Deployment $recorded failed earlier; dropping it and uploading the bundle again." >&2
            jq '.errors' <<< "$(status "$recorded")" >&2 || true
            curl -sS --fail-with-body -X DELETE -H "$auth" "$portal/deployment/$recorded" || true
            ;;
        *)
            echo "Deployment $recorded is no longer known to the Portal; uploading the bundle again."
            ;;
    esac
fi

run=$("${tool[@]}" marker get --tag "$TAG" build-run)
if [ -z "$run" ]; then
    echo "The release description names no build run with a Maven Central bundle; run Release Assets for $TAG." >&2
    exit 1
fi
bundle_dir="$RUNNER_TEMP/central-bundle"
rm -rf "$bundle_dir"
gh run download "$run" --repo "$GITHUB_REPOSITORY" --name maven-central-bundle --dir "$bundle_dir"
bundle="$bundle_dir/paccor-$version-central-bundle.zip"
if [ ! -f "$bundle" ]; then
    echo "Build run $run holds no paccor-$version-central-bundle.zip:" >&2
    ls "$bundle_dir" >&2
    exit 1
fi

name=$(jq -rn --arg name "paccor $version" '$name | @uri')
id=$(curl -sS --fail-with-body -X POST -H "$auth" -F "bundle=@$bundle" \
    "$portal/upload?name=$name&publishingType=$publishing_type")
echo "Uploaded $(basename "$bundle") as deployment $id ($publishing_type)."
"${tool[@]}" marker set --tag "$TAG" maven-central-deployment "$id"
await "$id"

#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
set -euo pipefail

bundle="${1:?usage: publish-android-internal.sh BUNDLE VERSION_CODE VERSION_NAME}"
version_code="${2:?missing version code}"
version_name="${3:?missing version name}"
: "${SEND_PLAY_ACCESS_TOKEN:?missing Play API access token}"
if [[ ! -s "$bundle" || ! "$version_code" =~ ^[1-9][0-9]{0,9}$ ]] || (( version_code > 2100000000 )); then
  echo 'Expected a nonempty AAB and a valid Android versionCode.' >&2
  exit 1
fi

package=dev.sorane.send
publisher=https://androidpublisher.googleapis.com
app_url="$publisher/androidpublisher/v3/applications/$package"
edits_url="$app_url/edits"
bundle_hash="$(sha256sum "$bundle" | cut -d' ' -f1)"

play_request() {
  local response
  if ! response="$(curl --silent --show-error --fail-with-body --connect-timeout 15 --max-time 600 \
    --header "Authorization: Bearer $SEND_PLAY_ACCESS_TOKEN" "$@")"; then
    jq -r '.error.message // empty' <<< "$response" >&2 || true
    return 1
  fi
  printf '%s\n' "$response"
}

edit_id="$(play_request --request POST --header 'Content-Type: application/json' \
  --data '{}' "$edits_url" | jq -er '.id')"
edit_url="$edits_url/$edit_id"
discard_edit() {
  play_request --request DELETE "$edit_url" > /dev/null || true
}
trap discard_edit EXIT

tracks="$(play_request "$edit_url/tracks")"
# Play installations have used both names. Resolve the existing track instead of
# treating an unknown track as permission to create a new one.
internal_track="$(jq -er '[.tracks[] | select(.track == "internal" or .track == "qa")]
  | sort_by(.track) | .[0].track' <<< "$tracks")"
track_url="$edit_url/tracks/$internal_track"
track="$(play_request "$track_url")"
current_code="$(jq -r '[.releases[]? | select(.status == "completed") | .versionCodes[]? | tonumber] | max // 0' <<< "$track")"

if (( version_code < current_code )); then
  echo "Internal testing already has versionCode $current_code. Choose a higher versionCode." >&2
  exit 1
fi

bundle_info="$(play_request "$edit_url/bundles" |
  jq -c --argjson code "$version_code" 'first(.bundles[]? | select(.versionCode == $code)) // empty')"
if [[ -z "$bundle_info" ]]; then
  upload_url="$publisher/upload/androidpublisher/v3/applications/$package/edits/$edit_id/bundles?uploadType=media"
  bundle_info="$(play_request --request POST --header 'Content-Type: application/octet-stream' \
    --data-binary "@$bundle" "$upload_url")"
fi
jq -e --argjson code "$version_code" --arg hash "$bundle_hash" \
  '.versionCode == $code and (.sha256 | ascii_downcase) == $hash' <<< "$bundle_info" > /dev/null || {
  echo "The Play bundle for versionCode $version_code does not match this build." >&2
  exit 1
}

if (( version_code > current_code )); then
  release="$(jq -n --arg track "$internal_track" --arg code "$version_code" --arg name "$version_name" '
    {track: $track, releases: [{name: $name, versionCodes: [$code], status: "completed"}]}')"
  play_request --request PUT --header 'Content-Type: application/json' --data "$release" "$track_url" > /dev/null
  play_request --request POST "$edit_url:validate" > /dev/null
  play_request --request POST "$edit_url:commit" > /dev/null
else
  discard_edit
fi
trap - EXIT

releases_url="$app_url/tracks/$internal_track/releases"
for attempt in {1..9}; do
  if releases="$(play_request "$releases_url")"; then
    state="$(jq -r --argjson code "$version_code" '
      first(.releases[]? | select(any(.activeArtifacts[]?; .versionCode == $code)) | .releaseLifecycleState) // "pending"
    ' <<< "$releases")"
    if [[ "$state" == RELEASE_LIFECYCLE_STATE_PUBLISHED ]]; then
      echo "$package versionCode $version_code is published on the $internal_track track."
      exit 0
    fi
  else
    state=unavailable
  fi
  echo "Play release state ($attempt/9): $state"
  if [[ "$state" == RELEASE_LIFECYCLE_STATE_NOT_APPROVED || "$state" == RELEASE_LIFECYCLE_STATE_NOT_SENT_FOR_REVIEW ]]; then
    break
  fi
  if (( attempt < 9 )); then
    sleep 10
  fi
done
echo "Play did not confirm distribution of versionCode $version_code. Check its release status before retrying." >&2
exit 1

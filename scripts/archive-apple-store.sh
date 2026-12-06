#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
set -euo pipefail

if [[ $# -lt 3 || $# -gt 4 ]]; then
  echo 'Usage: scripts/archive-apple-store.sh ios|macos VERSION BUILD_NUMBER [--upload]' >&2
  exit 2
fi
platform=$1
version=$2
build=$3
mode=${4:-}
if [[ ! "$version" =~ ^[0-9]+\.[0-9]+(\.[0-9]+)?$ ||
      ! "$build" =~ ^[1-9][0-9]{0,3}(\.[0-9]{1,2}){0,2}$ ||
      ( -n "$mode" && "$mode" != --upload ) ]]; then
  echo 'Use a numeric marketing version and a valid Apple CFBundleVersion.' >&2
  exit 2
fi
case "$platform" in
  ios)
    scheme=soraneSend-iOS
    destination='generic/platform=iOS'
    plist='Info.plist'
    ;;
  macos)
    scheme=soraneSend-macOS
    destination='generic/platform=macOS'
    plist='Contents/Info.plist'
    ;;
  *)
    echo 'Choose ios or macos.' >&2
    exit 2
    ;;
esac

cd "$(git rev-parse --show-toplevel)"
destination_dir="$PWD/target/apple-store/$platform"
archive="$destination_dir/$scheme.xcarchive"
if [[ -e "$archive" ]]; then
  echo "Archive already exists at $archive. Move it before creating a new build." >&2
  exit 2
fi

signing=(CODE_SIGNING_ALLOWED=NO)
authentication=()
if [[ "$mode" == --upload ]]; then
  signing=(-allowProvisioningUpdates)
  if [[ "${GITHUB_ACTIONS:-}" == true || -n "${ASC_API_KEY_ID:-}${ASC_API_ISSUER_ID:-}${ASC_API_KEY_P8_BASE64:-}" ]]; then
    : "${ASC_API_KEY_ID:?Set the App Store Connect team API key ID}"
    : "${ASC_API_ISSUER_ID:?Set the App Store Connect issuer ID}"
    : "${ASC_API_KEY_P8_BASE64:?Set the base64 App Store Connect team API private key}"
    umask 077
    temp_key=$(mktemp -d)
    trap 'rm -rf "$temp_key"' EXIT
    printf '%s' "$ASC_API_KEY_P8_BASE64" | base64 --decode > "$temp_key/apple-key.p8"
    chmod 600 "$temp_key/apple-key.p8"
    unset ASC_API_KEY_P8_BASE64
    authentication=(
      -authenticationKeyPath "$temp_key/apple-key.p8"
      -authenticationKeyID "$ASC_API_KEY_ID"
      -authenticationKeyIssuerID "$ASC_API_ISSUER_ID"
    )
  fi
fi

mkdir -p "$destination_dir"
xcodegen generate --spec sdk/ios/SendApp/project.yml
xcodebuild -project sdk/ios/SendApp/soraneSend.xcodeproj -scheme "$scheme" \
  -destination "$destination" -archivePath "$archive" \
  "MARKETING_VERSION=$version" "CURRENT_PROJECT_VERSION=$build" \
  "${signing[@]}" ${authentication[@]+"${authentication[@]}"} archive

app="$archive/Products/Applications/soraneSend.app"
info="$app/$plist"
[[ "$(plutil -extract CFBundleIdentifier raw "$info")" == dev.sorane.send ]]
[[ "$(plutil -extract CFBundleShortVersionString raw "$info")" == "$version" ]]
[[ "$(plutil -extract CFBundleVersion raw "$info")" == "$build" ]]
printf 'platform=%s\nversion=%s\nbuild=%s\ncommit=%s\n' "$platform" "$version" "$build" \
  "$(git rev-parse HEAD)" > "$destination_dir/BUILD-METADATA.txt"

if [[ "$mode" == --upload ]]; then
  codesign --verify --deep --strict "$app"
  options="$destination_dir/ExportOptions.plist"
  plutil -create xml1 "$options"
  plutil -insert method -string app-store-connect "$options"
  plutil -insert destination -string upload "$options"
  plutil -insert signingStyle -string automatic "$options"
  plutil -insert teamID -string B9XQU4JP48 "$options"
  plutil -insert manageAppVersionAndBuildNumber -bool NO "$options"
  xcodebuild -exportArchive -archivePath "$archive" -exportPath "$destination_dir/export" \
    -exportOptionsPlist "$options" -allowProvisioningUpdates \
    ${authentication[@]+"${authentication[@]}"}
fi

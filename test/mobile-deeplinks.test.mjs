// SPDX-License-Identifier: MIT OR Apache-2.0
// Verifies cross-platform mobile deep-link & distribution artifacts:
// - Apple App Site Association (`dist/.well-known/apple-app-site-association`) + JSON header
// - Android Digital Asset Links (`dist/.well-known/assetlinks.json`)
// - iOS/macOS Associated Domains entitlements & XcodeGen project.yml team/bundle alignment
// - AndroidManifest.xml autoVerify intent filters for /app/guide/, /app/form/, /spot/

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { test } from 'node:test';

const EXPECTED_APPLE_APP_ID = 'B9XQU4JP48.dev.sorane.send';

test('dist/.well-known/apple-app-site-association covers guide, form, and spot Universal Links with application/json header', () => {
  const aasa = JSON.parse(readFileSync(resolve('dist/.well-known/apple-app-site-association'), 'utf8'));
  const detail = aasa.applinks?.details?.[0];
  assert.ok(detail, 'applinks.details[0] must exist');
  assert.deepEqual(detail.appIDs, [EXPECTED_APPLE_APP_ID]);
  const paths = new Set((detail.components ?? []).map((c) => c['/']));
  for (const required of ['/app/guide/*', '/app/guide', '/app/form/*', '/app/form', '/spot/*', '/spot', '/identity/complete']) {
    assert.ok(paths.has(required), `Missing AASA component path: ${required}`);
  }
  assert.deepEqual(aasa.webcredentials?.apps, [EXPECTED_APPLE_APP_ID]);

  const headers = readFileSync(resolve('dist/_headers'), 'utf8');
  assert.match(headers, /\/\.well-known\/apple-app-site-association\n\s+Content-Type: application\/json\b/);
});

test('dist/.well-known/assetlinks.json and AndroidManifest.xml authorize dev.sorane.send deep links', () => {
  const assetLinks = JSON.parse(readFileSync(resolve('dist/.well-known/assetlinks.json'), 'utf8'));
  const entry = assetLinks.find((item) => item?.target?.package_name === 'dev.sorane.send');
  assert.ok(entry, 'assetlinks.json must include dev.sorane.send');
  assert.ok(entry.relation.includes('delegate_permission/common.handle_all_urls'));
  assert.ok(entry.relation.includes('delegate_permission/common.get_login_creds'));

  const manifest = readFileSync(resolve('sdk/android/app/src/main/AndroidManifest.xml'), 'utf8');
  assert.match(manifest, /android:autoVerify="true"/);
  assert.match(manifest, /android:host="send\.sorane\.dev"/);
  assert.match(manifest, /\/app\/guide\//);
  assert.match(manifest, /\/app\/form\//);
  assert.match(manifest, /\/identity\/complete/);
});

test('iOS/macOS entitlements and project.yml align with Associated Domains and SendKit defaultPortalRelay is public', () => {
  const projectYml = readFileSync(resolve('sdk/ios/SendApp/project.yml'), 'utf8');
  assert.match(projectYml, /DEVELOPMENT_TEAM:\s*B9XQU4JP48/);
  assert.match(projectYml, /PRODUCT_BUNDLE_IDENTIFIER:\s*dev\.sorane\.send/);

  const iosEntitlements = readFileSync(resolve('sdk/ios/SendApp/Distribution/iOS.entitlements'), 'utf8');
  assert.match(iosEntitlements, /<key>com\.apple\.developer\.associated-domains<\/key>/);
  assert.match(iosEntitlements, /<string>applinks:send\.sorane\.dev<\/string>/);
  assert.match(iosEntitlements, /<string>webcredentials:send\.sorane\.dev<\/string>/);

  const macEntitlements = readFileSync(resolve('sdk/ios/SendApp/Distribution/macOS.entitlements'), 'utf8');
  assert.match(macEntitlements, /<key>com\.apple\.developer\.associated-domains<\/key>/);
  assert.match(macEntitlements, /<string>applinks:send\.sorane\.dev<\/string>/);

  const portalSwift = readFileSync(resolve('sdk/ios/SendKit/Sources/SendKit/ProcedurePortal.swift'), 'utf8');
  assert.match(portalSwift, /^public let defaultPortalRelay = /m);
});

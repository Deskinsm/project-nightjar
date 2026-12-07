# Nightjar ATAK-CIV Plugin (Phase 1)

This directory holds the ATAK-CIV plugin that ports the Phase 0 validation client into a real ATAK map context.

## Trust boundary (unchanged)

- This plugin is an **untrusted client**.
- It may call `POST /v1/missions/validate` (loopback only in Phase 0).
- It must never issue approvals, hold signing keys, or talk to any vehicle executor.
- Every response must display the service constants:
  - `authorization: REQUIRED_NOT_GRANTED`
  - `execution: NOT_AVAILABLE_IN_THIS_SERVICE`

## Prerequisites

1. Create a free account at [tak.gov](https://tak.gov).
2. Download ATAK-CIV (app) and the matching SDK for a recent version (5.5 or 5.8 recommended).
3. Install Android Studio and the Android SDK/NDK that matches the ATAK version.
4. Follow the official TPC plugin template setup (copy `plugin-examples/plugintemplate` or use a Kotlin starter).

## Integration steps

1. Create a new plugin project from the official template.
2. Copy the Kotlin sources from this directory into the template project (adjust package names as needed).
3. Add OkHttp dependency.
4. Point `local.properties` at your ATAK SDK.
5. Build the civ variant and sideload the APK into ATAK-CIV.

## Compatibility

Pin the target ATAK API version in the plugin manifest once you choose a specific SDK release. Current public range is 5.5–5.8.

## Status

Phase 1 scaffolding. The validation call and map interaction are stubs that follow the Phase 0 contract.

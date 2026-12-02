# Android ADB MCP

Upstream: https://github.com/iksnerd/adb-mcp, release v0.25.0.

Cloud build and emulator validation uses the reusable workflow `.github/workflows/android-adb-mcp.yml`. It runs the actual upstream stdio MCP server, not a simulated ADB implementation. The workflow can be called from another repository; the checkout is the caller's own source. Use it only with trusted source and its own authorization. Public runs publish public synthetic evidence; private source belongs in a private caller repository.

Example caller workflow (set actual package and expected screen text):
```yaml
name: Android build and smoke test
on: workflow_dispatch
permissions:
  contents: read
jobs:
  verify:
    uses: drdroid78/Ghidra-Cloud/.github/workflows/android-adb-mcp.yml@main
    with:
      project_dir: .
      package: com.example.app
      gradle_task: assembleDebug
      expected_text: Expected screen text
```

Evidence: actual tool catalog, build result, app runtime state, UI tree, screenshot, filtered logcat, APK(s) and SHA-256. A successful smoke test proves only the selected launch/UI check, not every feature.

For a real device, run `android/install-adb-mcp.ps1` on Windows x64 from a PowerShell session. It retains an existing binary, downloads and verifies the pinned upstream release only if absent, detects the existing SDK and lists devices. Connect the phone over USB and approve Android's debugging prompt. Register the emitted stdio configuration using the existing local MCP-capable client/executor. No ADB TCP port is exposed. A cloud-only chat cannot reach local stdio without an authorized local executor or secure tunnel; a local configuration is not proof of such a connection. Confirm doctor, list_devices and explicit device serial before any device modifications. Do not clear application data or change device settings without authorization.

# Two Windows guests

The regular Windows CI job builds the React bundle, checks IPC arguments in Chrome and runs Rust library tests. The separate Windows pair test starts the actual Tauri binaries. It needs two interactive desktops with working WebView2 and screen capture.

## Prepare an isolated pair

1. Create two disposable Windows guests from clean snapshots with distinct user profiles. Use a private switch containing only these guests. Do not clone K-Connect identities, mount host drives or use a personal desktop. The host script accepts a matching test ID automatically with only screen viewing enabled. A desk ID alone does not authenticate a computer.
2. In each guest, follow the Windows build prerequisites in the README. From the repository root run the commands below before disconnecting external networking.

```powershell
npm --prefix apps/desktop ci
npm --prefix apps/desktop run build
cargo build --locked --release -p kconnect-desktop
```

3. Open the app once in each guest, note each nine-digit desk ID, then exit both apps. Leave both Windows sessions unlocked. Ensure the controller can reach the host's private TCP port 7446. No public relay or inbound internet access is needed.

## Run

Set the variables below to the two IDs without spaces and the host guest's private IPv4 address. Run the host command first, followed by the controller within 60 seconds. Both commands run from `apps/desktop` in their respective guests.

```powershell
# Host guest
node tests/windows-pair.mjs host $ControllerId

# Controller guest
node tests/windows-pair.mjs controller $HostId $HostIPv4
```

The test uses a temporary WebView2 profile with a loopback debugging endpoint, checks the caller ID, limits the grant to screen viewing, waits for a rendered frame and ends the session. Both processes must report PASS. It does not exercise audio playback, input injection, UAC or the Windows service. Revert both snapshots after testing to remove app state, logs and temporary profiles.

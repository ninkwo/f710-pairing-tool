# F710Tool — Re-pairing tool for the Logitech F710 wireless gamepad

**English** | [简体中文](README.zh-CN.md)

A small Windows helper for fixing a **Logitech F710 gamepad / USB receiver mismatch** — the two simply won't pair.
It wraps Logitech's official F710 connection utility, restores the runtime component whose absence makes the
official tool silently do nothing, and automates the UI clicks and result detection.

> Unofficial tool, not affiliated with Logitech. Use at your own risk — see [Risks and limitations](#risks-and-limitations).

## Background: why the official tool "pretends" to work

Logitech's official `F710ConnectUtility_2.15.264.exe` is only a UI shell. The actual wireless layer is
`DJAPI.dll` (Logitech Unifying Software v2.10.13), which it loads only from `%TEMP%`:

```
%TEMP%\DJAPI.dll
```

On many machines this file is missing (removed by cleanup tools, a new machine, never installed).
The official program's UI still works perfectly — you can click Continue, it shows the four steps, the
countdown runs — but **it never performs a single device I/O**, pairing always fails, and **no error is shown**.

`DJAPI.dll` is actually embedded in the official exe's resource section (a 241,664-byte PE resource).
This tool extracts it and writes it back to `%TEMP%`, and the official tool immediately starts working.

## What it does

1. Downloads `F710ConnectUtility_2.15.264.exe` from **Logitech's official CDN** and verifies its SHA256
   (this repo does not ship Logitech binaries; they are generated locally on first run)
2. Extracts `DJAPI.dll` from the exe's resource section and verifies its SHA256
3. Checks the receiver state: continues only in normal mode (`PID_C21F` or `PID_C219`);
   **refuses to run** if it detects DFU mode (`PID_C22F`)
4. Writes the DLL to `%TEMP%`, launches the official utility, clicks **Continue** (`继续`) automatically
5. Polls the dialog text: **Connected** (`已连接`) means success; timeout or program exit means failure

## Requirements

- Windows 10 / 11 with the built-in PowerShell 5.1
- Internet access on first run (downloads a ~2 MB program from Logitech)
- One F710 receiver in normal mode + its gamepad

## Usage

1. Plug in only the **one** receiver you want to pair (unplug any others)
2. Double-click `F710Tool.cmd`
3. The tool launches the official program and clicks Continue; then follow the on-screen steps:

   1. **Unplug the receiver**
   2. **Remove one battery** (so the gamepad is fully powered off)
   3. **Plug the receiver back into the same USB port**
   4. **Reinsert the battery within 30 seconds**

4. When the window shows **Connected** (`已连接`), pairing is complete and the tool exits automatically.

### Why the battery must really be removed

The gamepad only broadcasts its ID to the receiver **at the moment it powers on**. If the battery stays in,
the tool never sees a "power-up" event and the countdown will inevitably time out. No software can substitute
for this step.

### Options

| Command | Purpose |
|---|---|
| `F710Tool.cmd` | Pair one set: prepare files → launch → auto-click Continue → watch result |
| `F710Tool.cmd -Verify` | After pairing, sample XInput to verify the gamepad is really streaming data |
| `F710Tool.cmd -Diagnose` | Only check receiver state; do nothing else |
| `F710Tool.cmd -NoAuto` | Do not auto-click Continue; you click it manually |

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Success |
| 1 | Missing files, or download / extraction failed |
| 2 | DFU mode (`C22F`) detected — refused |
| 3 | No receiver plugged in |
| 4 | Multiple receivers plugged in |
| 5 | Official program exited unexpectedly |
| 6 | **Connected** not seen within 5 minutes |

### Verification

`Win+R` → `joy.cpl` → double-click "Xbox 360 Controller" → Properties, then move the sticks / press buttons.
The gamepad has an **X / D** mode switch on top: set it to **X** for XInput (enumerates as `PID_C21F`),
or **D** for DirectInput (`PID_C219`). Switching modes does **not** require re-pairing.

### Localized UI note

The official utility's dialogs are localized (Chinese `继续` / `已连接` on Chinese Windows, presumably
`Continue` / `Connected` on English Windows). The tool's auto-click, step detection and success detection
accept both the Chinese and the English labels; the `-NoAuto` switch is available if the automation does not
match your locale.

## Files

| File | Description | Committed to the repo? |
|---|---|---|
| `F710Tool.cmd` | Double-click entry point | Yes |
| `F710Tool.ps1` | Main logic | Yes |
| `README.md` | English README | Yes |
| `README.zh-CN.md` | Chinese README | Yes |
| `.gitignore` | Ignores logs and locally generated Logitech binaries | Yes |
| `F710ConnectUtility_2.15.264.exe` | Official program; downloaded on first run | No |
| `DJAPI.dll` | Extracted from the official program on first run | No |
| `F710Tool.log` | Local operation log (contains receiver serial numbers) | No |

Checksums:

- `F710ConnectUtility_2.15.264.exe`: SHA256 `E8B3400ACAD4C3563D8CE6ABB564A3D29F24E04CD9B44962819392B07B31E67A`
- `DJAPI.dll`: SHA256 `185D70216AC1053E39A2AEA11FE7BCBFBF5E241401C2C659764B3B3C7FE20202`

Official download URL:

```
https://download01.logi.com/web/ftp/pub/techsupport/joystick/F710ConnectUtility_2.15.264.exe
```

If the automatic download fails, download it manually and place it next to `F710Tool.ps1`; the tool will
extract the DLL automatically.

## Risks and limitations

- **A receiver already stuck in DFU mode (`PID_C22F`) cannot be repaired.** Its radio is off, pairing
  necessarily fails, and further writes may leave it permanently stuck in the bootloader. The tool refuses
  to run in this state. Recovery would require a firmware package Logitech has never published.
- **The battery must really be removed**, otherwise the countdown will time out (see above).
- Many "brand new" standalone receivers sold online are themselves mismatched or of unknown origin.
  Buy the gamepad + receiver as a complete set instead of just a receiver.
- Do not drag or close the tool window during pairing, and do not retry repeatedly while the receiver is in
  DFU mode.

## Privacy

- The local log `F710Tool.log` is written next to the script and contains receiver serial numbers and
  timestamps. It is listed in `.gitignore` and is never committed. Do not bundle it when sharing the tool.
- The tool collects and uploads nothing. Its only network access is downloading the official program from
  Logitech's CDN.

## How it works (for the curious)

- On startup the official program tries to load `%TEMP%\DJAPI.dll` (Unifying Software 2.10.13, 32-bit).
  When it is missing, the program shows no error and simply idles.
- The tool walks the resource directory of the official exe and writes out the largest PE resource
  (`MZ` header) as-is. It is implemented in pure PowerShell with no external dependencies such as Python
  or pefile.
- Receiver PIDs during the process: `C21F` (XInput, normal) → `C22F` (DFU mode) → back to `C21F` after
  success. `C219` is the normal DirectInput PID.
- "Auto-click Continue" sends `BM_CLICK` to the official window's Continue button; "success detection"
  enumerates the child controls' text looking for `已连接` / `Connected`.

## Disclaimer

This is an unofficial community tool. It is not affiliated with, endorsed by, or sponsored by Logitech.
"Logitech" and "F710" are trademarks of Logitech. The tool only invokes the official program that Logitech
publicly distributes; that program is not redistributed in this repository. Any device damage or data loss
caused by using this tool is the user's own responsibility.

## License

This project is released under the [MIT License](LICENSE): free to use, modify and distribute (including
commercially), provided that the copyright notice and license text are retained.

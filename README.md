# Tuya Lightleak for Android

An Android application that implements the [Lightleak exploit](https://kuba.szczodrzynski.pl/posts/writeups/cloudcutter-lightleak/) for dumping and flashing firmware on Tuya IoT devices.

## Overview

This app allows you to extract firmware from Tuya devices using the Lightleak exploit, which leverages an out-of-bounds write vulnerability to execute custom code on BK7231T/BK7231N chips. Unlike the original cloudcutter approach, this does not require an ESP device to act as a custom AP - your Android phone handles everything.

## How It Works

### The Exploit Chain

1. **WiFi Hotspot Setup**: The app creates a WiFi hotspot with a specially crafted password containing the ARM stager code.

2. **Device Connection**: When a Tuya device in AP mode connects to your hotspot, it stores the WiFi credentials in the Fast Connect Info (FCI) structure in flash memory - including the stager code in the password field.

3. **Initial Exploit**: The app sends a UDP packet with an overflow token that overwrites the `finish_cb()` function pointer, redirecting execution to the stager code stored in flash.

4. **Stager Execution**: The stager (56 bytes of ARM Thumb-2 code) runs on the device:
   - Detects which CPU register holds the UDP task data pointer
   - Fixes the socket descriptor to keep the device responsive
   - Searches for bootloader functions using magic value detection
   - Can call arbitrary functions to write more code to flash

5. **Proper Payload**: A larger C program is written to flash and executed, which can:
   - Read the entire flash memory
   - Send firmware chunks back via UDP
   - Optionally disable the AP-mode timeout timer

### Supported Devices

- **BK7231T**: Fully supported with all known bootloader versions
- **BK7231N**: Experimental support (XOR-encoded FCI may cause issues)

Devices must be vulnerable to the original Cloudcutter exploit (firmware from before 2022).

## Usage

### Prerequisites

1. Android device running Android 8.0 (API 26) or higher
2. Tuya device in AP configuration mode
3. Location permissions (required for WiFi operations on Android)

### Steps

1. Put your Tuya device in AP mode (usually by holding a button for 5-10 seconds)
2. Open the app and configure the hotspot SSID
3. Select your chip type (BK7231T or BK7231N)
4. Tap "Start Exploit"
5. Connect the Tuya device to your hotspot (or wait for auto-connect)
6. Wait for the firmware dump to complete
7. The firmware file will be saved to your device storage

## Technical Details

### Memory Layout (BK7231T)

| Address | Description |
|---------|-------------|
| 0x0000 - 0x10000 | Bootloader |
| 0x10000 - 0x108700 | Application |
| 0x1E2000 | Fast Connect Info (FCI) |
| 0x400000 - 0x440000 | RAM |

### FCI Structure

```c
struct fci_t {
    uint8_t ssid[33];
    uint8_t bssid[6];
    uint8_t security;
    uint8_t channel;
    uint8_t psk[64];
    uint8_t passwd[65];  // <-- Stager code stored here
};
```

### Stager Code

The stager is 56 bytes of ARM Thumb-2 code that fits within the CRC blocks of the FCI password field. It handles:

- Register detection (r4 vs r5 for UDP task data)
- Socket FD restoration
- Bootloader magic value searching
- Function calling (both integer and pointer variants)

### UDP Protocol

**Tuya AP Mode Port**: 6669

**Response Port**: 6670

**Packet Structure**:
```
Offset  Size    Description
0x00    var     JSON payload: {"ssid":"","passwd":"","token":"..."}
0x48    8*N     Command list (word0: command/magic, word1: argument)
0xF0    4       Socket FD to restore
0xF4    4       Bootloader magic address (0xB000)
0xF8    4       Target storage address in RAM
0xFC    4       Register detection magic (0xFF)
```

## Building

### Requirements

- Android Studio Hedgehog (2023.1.1) or later
- JDK 17
- Android SDK 34

### Build Steps

```bash
# Clone the repository
git clone https://github.com/nabilmerk/tuya-cloudcutter-android.git
cd tuya-lightleak-android

# Build debug APK
./gradlew assembleDebug

# Install on device
./gradlew installDebug
```

### Building the Proper Payload

The proper payload must be cross-compiled for ARM Cortex-M0:

```bash
# Install ARM toolchain
sudo apt install gcc-arm-none-eabi

# Compile
arm-none-eabi-gcc -mcpu=cortex-m0 -mthumb -Os -nostdlib -static \
    -Wl,-Tpayload.ld -o payload.elf payload.c
arm-none-eabi-objcopy -O binary payload.elf payload.bin

# Copy to assets
cp payload.bin app/src/main/assets/payloads/
```

## Security Notice

This tool is intended for:
- Security research on devices you own
- Educational purposes
- Legitimate firmware backup and modification

**Do not use this tool on devices you do not own or without proper authorization.**

## Known Limitations

1. **BK7231N Support**: Experimental and may not work on all devices due to XOR-encoded FCI
2. **Hotspot Compatibility**: Some Android devices may have issues creating hotspots
3. **Device Detection**: The app may not detect all connected clients
4. **Firmware Size**: Large firmware dumps may timeout or fail

## Credits

- [Kuba Szczodrzyński](https://kuba.szczodrzynski.pl/) - Original Lightleak exploit and writeup
- [tuya-cloudcutter](https://github.com/tuya-cloudcutter/tuya-cloudcutter) - Original cloudcutter project
- @kmhn - Cloudcutter exploit discovery

## License

MIT License - See [LICENSE](LICENSE) file for details.

## Disclaimer

This software is provided "as is", without warranty of any kind. Use at your own risk. The authors are not responsible for any damage to devices or data loss.

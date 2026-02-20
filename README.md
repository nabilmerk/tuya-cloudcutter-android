# Tuya Lightleak for Android

An Android application that implements the [Lightleak exploit](https://kuba.szczodrzynski.pl/posts/writeups/cloudcutter-lightleak/) for dumping and flashing firmware on Tuya IoT devices.

## Features

- **Dump Firmware**: Extract the complete firmware from BK7231T/BK7231N devices
- **Flash Firmware**: Write custom firmware to devices
- **Dual Chip Support**: Works with both BK7231T and BK7231N chips
- **No External Hardware**: Uses your phone's WiFi hotspot instead of ESP devices

## Overview

This app allows you to dump and flash firmware on Tuya devices using the Lightleak exploit, which leverages an out-of-bounds write vulnerability to execute custom code on BK7231T/BK7231N chips. Unlike the original cloudcutter approach, this does not require an ESP device to act as a custom AP - your Android phone handles everything.

## Supported Devices

| Chip | Status | Notes |
|------|--------|-------|
| **BK7231T** | ✅ Supported | Full support with bootloader profiles |
| **BK7231N** | ⚠️ Experimental | XOR-encoded FCI may cause issues |

Devices must be vulnerable to the original Cloudcutter exploit (firmware from before 2022).

## How It Works

### The Exploit Chain

1. **WiFi Hotspot Setup**: The app creates a WiFi hotspot with a specially crafted password containing the ARM stager code.

2. **Device Connection**: When a Tuya device in AP mode connects to your hotspot, it stores the WiFi credentials in the Fast Connect Info (FCI) structure in flash memory - including the stager code in the password field.

3. **Initial Exploit**: The app sends a UDP packet with an overflow token that overwrites the `finish_cb()` function pointer, redirecting execution to the stager code stored in flash.

4. **Stager Execution**: The stager (56 bytes of ARM Thumb-2 code) runs on the device:
   - Detects which CPU register holds the UDP task data pointer
   - Fixes the socket descriptor to keep the device responsive
   - Searches for bootloader functions using magic value detection
   - Can call arbitrary functions to read/write flash

5. **Proper Payload**: A larger C program is written to flash and executed, which can:
   - Read the entire flash memory and send via UDP (dump)
   - Write data to flash (flash)

### Chip-Specific Details

#### BK7231T
- FCI at flash offset `0x1E2000`
- Flash functions available in bootloader
- Standard (non-XOR) FCI encoding

#### BK7231N
- FCI at flash offset `0x1D1000`
- Flash functions in app binary (BootROM not accessible)
- FCI may be XOR-encoded
- May include IP address fields in FCI

## Usage

### Prerequisites

1. Android device running Android 8.0 (API 26) or higher
2. Tuya device in AP configuration mode
3. Location permissions (required for WiFi operations on Android)

### Dump Firmware

1. Put your Tuya device in AP mode (usually by holding a button for 5-10 seconds)
2. Open the app and select **"Dump Firmware"** mode
3. Configure the hotspot SSID (optional)
4. Select your chip type (BK7231T or BK7231N)
5. Tap **"Dump"**
6. Connect the Tuya device to your hotspot
7. Wait for the firmware dump to complete
8. The firmware file will be saved to your device storage

### Flash Firmware

1. Put your Tuya device in AP mode
2. Open the app and select **"Flash Firmware"** mode
3. Select the firmware file to flash (.bin)
4. Configure settings and tap **"Flash"**
5. Connect the device and wait for completion

**⚠️ Warning**: Flashing incorrect firmware may brick your device!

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
0xF4    4       Bootloader magic address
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
cd tuya-cloudcutter-android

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
5. **Flashing Risk**: Incorrect firmware can permanently brick devices

## Project Structure

```
app/src/main/java/com/tuya/lightleak/
├── MainActivity.kt           # Main UI with Compose
├── exploit/
│   ├── ChipConfig.kt         # Chip-specific configurations
│   ├── StagerPayload.kt      # ARM stager code + CRC
│   ├── ExploitPacketBuilder.kt # UDP packet construction
│   ├── LightleakExploit.kt   # Main exploit orchestrator
│   └── LightleakService.kt   # Foreground service
├── network/
│   ├── WifiApManager.kt      # Hotspot management
│   └── UdpCommunication.kt   # UDP socket handling
└── ui/theme/                 # Material 3 theming

app/src/main/assets/payloads/
├── proper_payload.c          # C source for flash operations
└── payload.ld                # Linker script
```

## Credits

- [Kuba Szczodrzyński](https://kuba.szczodrzynski.pl/) - Original Lightleak exploit and writeup
- [tuya-cloudcutter](https://github.com/tuya-cloudcutter/tuya-cloudcutter) - Original cloudcutter project
- @kmhn - Cloudcutter exploit discovery

## License

MIT License - See [LICENSE](LICENSE) file for details.

## Disclaimer

This software is provided "as is", without warranty of any kind. Use at your own risk. The authors are not responsible for any damage to devices or data loss.

**English** | [简体中文](../zh-CN/04-testbed-inventory.md) | [Docs Index](../README.md)

# 04 — STM32 Firmware Testbed Inventory & Ground Truth

> **Engineering readiness tool — not legal advice.**

All 4 real-world STM32 firmware targets compiled cleanly on **Ubuntu 24.04** with **`arm-none-eabi-gcc 13.2.1 20231009`** (`GNU Tools / Debian 15:13.2.rel1-2`, `binutils 2.42`, `newlib 4.4.0`) with **zero patches to upstream firmware source code**.

Full machine-readable ground truth (SHA-512 / SHA-256 digests, symbol hits, and sample discarded functions) is tracked in [`testbed/artifacts/testbed_ground_truth.json`](../../testbed/artifacts/testbed_ground_truth.json).

---

## 1. Testbed Summary Table (4 Targets · 5 ELFs · 18/18 Components Resolved)

| Target ID | Upstream Repo & Commit | MCU / Resolved Linked Stack (`cra-stm32` v0.3.0) | `.ioc` | Primary Artifacts | `SHA-512` prefix (`.bin`) | Discarded Sections (`.map`) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **`stm32h5-zenoh-lwip`** | `joaomariolago/stm32h5-zenoh-lwip-demo` (`e9e6f7981c48`) | `STM32H563ZITx` · HAL `1.4.0`, FreeRTOS `10.6.2`, CMSIS-RTOS2 `2.1.3`, lwIP `2.1.3`, zenoh-pico `1.3.3` (`5/5`) | Yes (`FW_H5 V1.4.0`) | `firmware.elf` (`5.05 MB`), `.bin` (`257 KB`), `.map` (`3.0 MB`) | `38d611f2f62a5b6911e3...` | **`29,536`** (`.text`: `1,735`) |
| **`stm32h7-flexptp`** | `epagris/flexPTP-demo-NUCLEO-H743ZI` (`8aa610a486fa`) | `STM32H743ZI` · HAL `1.11.5`, FreeRTOS `11.1.0+`, CMSIS-RTOS2 `2.1.3`, lwIP `2.2.2` (`4/4`) | No | `flexptp-demo.elf` (`3.08 MB`), `.bin` (`208 KB`), `.map` (`710 KB`) | `ef7f6ab8b810a116272a...` | **`2,991`** (`.text`: `527`) |
| **`stm32f4-mongoose-minimal`** | `cesanta/mongoose` (`6fdef2367052`) | `STM32F429ZI` · Mongoose `7.24` (`1/1`) | No | `firmware.elf` (`1.62 MB`), `.bin` (`102 KB`), `.map` (`193 KB`) | `94c46b35fd27346d617a...` | **`779`** (`.text`: `250`) |
| **`stm32h7-can-sniffer`** *(App)* | `Clomann/stm32h7-CAN-sniffer` (`f4171157c3b9`) | `STM32H745ZI` (CM7 App) · HAL `1.11.1`, FreeRTOS `11.1.0`, lwIP `2.1.2`, coreJSON `3.3.0`, FatFs `0.15a`, LwRB `3.4.1` (`6/6`) | No | `CM7_app.elf` (`4.60 MB`), raw/signed/encrypted `.bin`, `.map` (`5.7 MB`) | `e195d4e37e24e2f02f15...` | **`34,033`** (`.text`: `1,079`) |
| **`stm32h7-can-sniffer`** *(Boot)* | `Clomann/stm32h7-CAN-sniffer` (`f4171157c3b9`) | `STM32H745ZI` (CM7 Boot) · Mbed TLS `3.6.5`, MCUboot `2.4.0` (`2/2`) | No | `CM7_boot.elf` (`3.25 MB`), `.bin` (`108 KB`), `.map` (`1.3 MB`) | `e5cd5d68552ffb5a111a...` | **`6,919`** (`.text`: `287`) |

*All 5 ELF binaries contain `.debug_macro`/`.debug_str` sections (`-g3`), including `stm32h7-can-sniffer`'s `Release` build.*

---

## 2. Exact Reproduction Commands

Raw clones live under `testbed/repos/` (gitignored) and copied outputs under `testbed/artifacts/<target>/` (binaries/maps gitignored).

### Target 1: `stm32h5-zenoh-lwip`
*Prerequisite*: `sudo apt-get install -y doxygen` (`stm32-mw-lwip/CMakeLists.txt:20` unconditionally runs `add_dependencies(dist lwipdocs)`).
```bash
git clone --depth 1 https://github.com/joaomariolago/stm32h5-zenoh-lwip-demo.git testbed/repos/stm32h5-zenoh-lwip
git -C testbed/repos/stm32h5-zenoh-lwip -c url."https://github.com/".insteadOf="git@github.com:" submodule update --init --depth 1 --recursive
cmake -S testbed/repos/stm32h5-zenoh-lwip/firmware -B testbed/repos/stm32h5-zenoh-lwip/firmware/build -DCMAKE_BUILD_TYPE=Debug -G Ninja
cmake --build testbed/repos/stm32h5-zenoh-lwip/firmware/build --target firmware -j
```

### Target 2: `stm32h7-flexptp`
*Note*: Initialize **only** the 4 GitHub submodules (`Modules/etherlib` points to an external Gitea server and is unused when `ETH_STACK="LWIP"`).
```bash
git clone --depth 1 https://github.com/epagris/flexPTP-demo-NUCLEO-H743ZI.git testbed/repos/stm32h7-flexptp
git -C testbed/repos/stm32h7-flexptp submodule update --init --depth 1 \
  Modules/embfmt Modules/lwip Drivers/stm32h7xx-hal-driver Modules/flexptp
cmake -S testbed/repos/stm32h7-flexptp -B testbed/repos/stm32h7-flexptp/build -DCMAKE_BUILD_TYPE=Debug -DCMAKE_EXPORT_COMPILE_COMMANDS=ON -G Ninja
cmake --build testbed/repos/stm32h7-flexptp/build -j
```

### Target 3: `stm32f4-mongoose-minimal`
```bash
git clone --depth 1 https://github.com/cesanta/mongoose.git testbed/repos/mongoose
make -C testbed/repos/mongoose/tutorials/stm32/nucleo-f429zi/minimal \
  LDFLAGS="-Tlink.ld -nostdlib -nostartfiles --specs nano.specs -lc -lgcc -Wl,--gc-sections -Wl,-Map=firmware.map"
```

### Target 4: `stm32h7-can-sniffer`
```bash
git clone --depth 1 https://github.com/Clomann/stm32h7-CAN-sniffer.git testbed/repos/stm32h7-can-sniffer
cd testbed/repos/stm32h7-can-sniffer
git submodule update --init --depth 1 libs/STM32_HAL/STM32H7 libs/mcuboot libs/coreJSON
git submodule update --init libs/lwip-tcpip
git submodule update --init --recursive libs/mbedtls
python3 -m pip install -r libs/mcuboot/scripts/requirements.txt
# Throwaway testbed keys (NEVER commit .keys/*.pem!)
mkdir -p .keys
python3 ./libs/mcuboot/scripts/imgtool.py keygen -k .keys/sign-ecdsa-p256.priv.pem -t ecdsa-p256
python3 ./libs/mcuboot/scripts/imgtool.py keygen -k .keys/enc-ecies-p256.priv.pem -t ecdsa-p256
python3 ./libs/mcuboot/scripts/imgtool.py getpub -k .keys/enc-ecies-p256.priv.pem -e pem -o .keys/enc-ecies-p256.pub.pem
cmake --fresh --preset Release_CM7_Boot -B ./build/bootloader && make -C ./build/bootloader -j
cmake --fresh --preset Release_CM7 -B ./build/application && make -C ./build/application -j
```

---

## 3. Five Real-World Parser Traps Identified

1. **Multi-version shadow trees inside one repo (`stm32h7-can-sniffer`)**:
   - **FreeRTOS**: `10.3.1` (vendored CubeH7) vs **`11.1.0`** (linked via FetchContent).
   - **lwIP**: `2.2.2` (unused submodule) vs **`2.1.2`** (linked from CubeH7).
   - **Mbed TLS**: `2.16.2` (CubeH7), `3.0.0` (`mcuboot/ext`), and **`3.6.5`** (linked into Boot).
   - *Design rule*: Cross-reference header paths against `dwarf-macro` and `compile_commands.json` rather than globbing directories.
2. **Mbed TLS 3.x moved `MBEDTLS_VERSION_STRING`**: From `include/mbedtls/version.h` (2.x) to `include/mbedtls/build_info.h` (3.x).
3. **Single-shot GCC hides object paths in `.map` (`stm32f4-mongoose-minimal`)**: Writes `/tmp/ccXXXXXX.o` in `Discarded input sections`, so section names (`.text.mg_*`) must also be inspected.
4. **Real `--gc-sections` reachability evidence**: Boot discards `2,461` Mbed TLS sections (e.g. `mbedtls_aes_xts_init`); App discards `9,836` lwIP sections.
5. **Multi-image products & `-g3` in Release**: Production devices ship bootloader, raw, signed, and encrypted binaries — each requires its own SHA-512 hash, and Release ELFs should be checked for retained DWARF sections.

[English](../en/04-testbed-inventory.md) | **简体中文** | [文档索引](../README.md)

# 04 — STM32 真实固件测试靶场清单

> **工程合规准备工具 — 非法律建议。**（Engineering readiness tool — not legal advice.）

全部 4 个真实 STM32 开源固件工程均在 **Ubuntu 24.04** + **`arm-none-eabi-gcc 13.2.1 20231009`**（`binutils 2.42`、`newlib 4.4.0`）下**零补丁编译通过**。

完整的机器可读真值记录（含完整 SHA-512 / SHA-256、符号命中及裁剪函数样例）位于 [`testbed/artifacts/testbed_ground_truth.json`](../../testbed/artifacts/testbed_ground_truth.json)。

---

## 1. 靶场总览（4 个工程 · 5 个 ELF · 18/18 组件全部解析）

| 目标 ID | 上游仓库与 Commit | MCU / 已解析链接栈（`cra-stm32` v0.3.0） | `.ioc` | 主要产物 | `SHA-512` 前缀（`.bin`） | `.map` 丢弃段数 |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **`stm32h5-zenoh-lwip`** | `joaomariolago/stm32h5-zenoh-lwip-demo` (`e9e6f7981c48`) | `STM32H563ZITx` · HAL `1.4.0`, FreeRTOS `10.6.2`, CMSIS-RTOS2 `2.1.3`, lwIP `2.1.3`, zenoh-pico `1.3.3` (`5/5`) | 有（`FW_H5 V1.4.0`） | `firmware.elf` (`5.05 MB`), `.bin` (`257 KB`), `.map` (`3.0 MB`) | `38d611f2f62a5b6911e3...` | **`29,536`**（`.text`: `1,735`） |
| **`stm32h7-flexptp`** | `epagris/flexPTP-demo-NUCLEO-H743ZI` (`8aa610a486fa`) | `STM32H743ZI` · HAL `1.11.5`, FreeRTOS `11.1.0+`, CMSIS-RTOS2 `2.1.3`, lwIP `2.2.2` (`4/4`) | 无 | `flexptp-demo.elf` (`3.08 MB`), `.bin` (`208 KB`), `.map` (`710 KB`) | `ef7f6ab8b810a116272a...` | **`2,991`**（`.text`: `527`） |
| **`stm32f4-mongoose-minimal`** | `cesanta/mongoose` (`6fdef2367052`) | `STM32F429ZI` · Mongoose `7.24` (`1/1`) | 无 | `firmware.elf` (`1.62 MB`), `.bin` (`102 KB`), `.map` (`193 KB`) | `94c46b35fd27346d617a...` | **`779`**（`.text`: `250`） |
| **`stm32h7-can-sniffer`** *(App)* | `Clomann/stm32h7-CAN-sniffer` (`f4171157c3b9`) | `STM32H745ZI` (CM7 App) · HAL `1.11.1`, FreeRTOS `11.1.0`, lwIP `2.1.2`, coreJSON `3.3.0`, FatFs `0.15a`, LwRB `3.4.1` (`6/6`) | 无 | `CM7_app.elf` (`4.60 MB`), raw/signed/encrypted `.bin`, `.map` (`5.7 MB`) | `e195d4e37e24e2f02f15...` | **`34,033`**（`.text`: `1,079`） |
| **`stm32h7-can-sniffer`** *(Boot)* | `Clomann/stm32h7-CAN-sniffer` (`f4171157c3b9`) | `STM32H745ZI` (CM7 Boot) · Mbed TLS `3.6.5`, MCUboot `2.4.0` (`2/2`) | 无 | `CM7_boot.elf` (`3.25 MB`), `.bin` (`108 KB`), `.map` (`1.3 MB`) | `e5cd5d68552ffb5a111a...` | **`6,919`**（`.text`: `287`） |

*注：全部 5 个 ELF（含 `stm32h7-can-sniffer` 的 `Release` 构建）均保留 `-g3` 的 `.debug_macro`/`.debug_str` 段。*

---

## 2. 复现编译命令

克隆源码置于 `testbed/repos/`（已 `.gitignore`），产物复制至 `testbed/artifacts/<target>/`（二进制与 `.map` 已 `.gitignore`）。

### 目标 1：`stm32h5-zenoh-lwip`
*前置依赖*：`sudo apt-get install -y doxygen`（ST 的 `stm32-mw-lwip/CMakeLists.txt:20` 无条件依赖 `lwipdocs`）。
```bash
git clone --depth 1 https://github.com/joaomariolago/stm32h5-zenoh-lwip-demo.git testbed/repos/stm32h5-zenoh-lwip
git -C testbed/repos/stm32h5-zenoh-lwip -c url."https://github.com/".insteadOf="git@github.com:" submodule update --init --depth 1 --recursive
cmake -S testbed/repos/stm32h5-zenoh-lwip/firmware -B testbed/repos/stm32h5-zenoh-lwip/firmware/build -DCMAKE_BUILD_TYPE=Debug -G Ninja
cmake --build testbed/repos/stm32h5-zenoh-lwip/firmware/build --target firmware -j
```

### 目标 2：`stm32h7-flexptp`
*注意*：仅初始化 4 个 GitHub 子模块（`ETH_STACK="LWIP"` 时未使用 `Modules/etherlib`）。
```bash
git clone --depth 1 https://github.com/epagris/flexPTP-demo-NUCLEO-H743ZI.git testbed/repos/stm32h7-flexptp
git -C testbed/repos/stm32h7-flexptp submodule update --init --depth 1 \
  Modules/embfmt Modules/lwip Drivers/stm32h7xx-hal-driver Modules/flexptp
cmake -S testbed/repos/stm32h7-flexptp -B testbed/repos/stm32h7-flexptp/build -DCMAKE_BUILD_TYPE=Debug -DCMAKE_EXPORT_COMPILE_COMMANDS=ON -G Ninja
cmake --build testbed/repos/stm32h7-flexptp/build -j
```

### 目标 3：`stm32f4-mongoose-minimal`
```bash
git clone --depth 1 https://github.com/cesanta/mongoose.git testbed/repos/mongoose
make -C testbed/repos/mongoose/tutorials/stm32/nucleo-f429zi/minimal \
  LDFLAGS="-Tlink.ld -nostdlib -nostartfiles --specs nano.specs -lc -lgcc -Wl,--gc-sections -Wl,-Map=firmware.map"
```

### 目标 4：`stm32h7-can-sniffer`
```bash
git clone --depth 1 https://github.com/Clomann/stm32h7-CAN-sniffer.git testbed/repos/stm32h7-can-sniffer
cd testbed/repos/stm32h7-can-sniffer
git submodule update --init --depth 1 libs/STM32_HAL/STM32H7 libs/mcuboot libs/coreJSON
git submodule update --init libs/lwip-tcpip
git submodule update --init --recursive libs/mbedtls
python3 -m pip install -r libs/mcuboot/scripts/requirements.txt
# 临时测试密钥（严禁提交 .keys/*.pem！）
mkdir -p .keys
python3 ./libs/mcuboot/scripts/imgtool.py keygen -k .keys/sign-ecdsa-p256.priv.pem -t ecdsa-p256
python3 ./libs/mcuboot/scripts/imgtool.py keygen -k .keys/enc-ecies-p256.priv.pem -t ecdsa-p256
python3 ./libs/mcuboot/scripts/imgtool.py getpub -k .keys/enc-ecies-p256.priv.pem -e pem -o .keys/enc-ecies-p256.pub.pem
cmake --fresh --preset Release_CM7_Boot -B ./build/bootloader && make -C ./build/bootloader -j
cmake --fresh --preset Release_CM7 -B ./build/application && make -C ./build/application -j
```

---

## 3. 发现的 5 个真实解析陷阱

1. **单仓库多版本影子目录（`stm32h7-can-sniffer`）**：
   - **FreeRTOS**：同时存在 `10.3.1`（CubeH7）与实际链接的 **`11.1.0`**（FetchContent）。
   - **lwIP**：同时存在未使用的 `2.2.2` 子模块与实际链接的 **`2.1.2`**（CubeH7）。
   - **Mbed TLS**：同时存在 `2.16.2`（CubeH7）、`3.0.0`（`mcuboot/ext`）与实际链接的 **`3.6.5`**（Boot）。
   - *设计准则*：必须通过 `dwarf-macro` 与 `compile_commands.json` 交叉锚定活跃路径，不能只靠目录扫描。
2. **Mbed TLS 3.x 移动了 `MBEDTLS_VERSION_STRING`**：由 `include/mbedtls/version.h`（2.x）迁移至 `include/mbedtls/build_info.h`（3.x）。
3. **单条 GCC 编译命令隐藏 `.map` 对象路径（`stm32f4-mongoose-minimal`）**：`Discarded input sections` 中出现 `/tmp/ccXXXXXX.o`，因此解析器必须同时匹配节名（如 `.text.mg_*`）。
4. **真实的 `--gc-sections` 可达性证据**：Boot 裁剪了 `2,461` 个 Mbed TLS 段（如 `mbedtls_aes_xts_init`）；App 裁剪了 `9,836` 个 lwIP 段。
5. **多镜像与 `Release` 保留 `-g3`**：量产固件同时交付 Bootloader、原始/签名/加密镜像，需分别计算 SHA-512，并检查 Release ELF 是否残留调试段。

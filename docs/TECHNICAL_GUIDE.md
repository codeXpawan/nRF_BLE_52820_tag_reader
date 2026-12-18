# nRF BLE 100-Tag Reader: Technical Guide

## 1. Purpose and scope

This project is a Nordic nRF Connect SDK (NCS) / Zephyr application that:

1. Passively scans BLE advertisements using coded PHY.
2. Filters a fixed 29-byte TI-stack-compatible advertising payload.
3. Derives a per-advertisement session key from the tag's random bytes.
4. AES-ECB-decrypts the 16-byte encrypted tag ID.
5. Tracks up to 200 active tag IDs.
6. Expires tags that are not seen for 90 seconds.
7. Sends `NEW` and `GONE` events to an ESP32 over Nordic SPIS1 using a
   32-byte binary packet.
8. Uses P0.03 as an interrupt/data-ready output to the ESP32.

The application source is `src/main.c`; the CMake target is
`BLE_nRF_100tag`. Build metadata under `build/` shows NCS v3.4.1 and
`nrf52833dk/nrf52820` as the primary target.

## 2. Repository layout

| Path | Purpose |
|---|---|
| `CMakeLists.txt` | Zephyr application build definition |
| `src/main.c` | Bluetooth scan, crypto, presence table, and SPI transport |
| `prj.conf` | Application and Zephyr/Kconfig settings |
| `nrf52833dk_nrf52820.overlay` | nRF52820 UART, AT2401C, and SPIS1 pin definitions |
| `nrf52840dk_nrf52840.overlay` | nRF52840 DK SPIS1 pin definitions |
| `docs/nrf52820_ram_optimization.md` | Historical and optimization notes |
| `build/` | Recorded nRF52820 build directory |
| `build_1/` | Recorded nRF52840 validation build directory |

Build directories are generated artifacts and are excluded by Git.

## 3. Hardware and pin assignments

### 3.1 nRF52820 primary board

The primary target is `nrf52833dk/nrf52820`, using the nRF52833 DK as a carrier
with the nRF52820 SoC target. The `nrf52833dk_nrf52820.overlay` assigns:

| Function | Pin | Notes |
|---|---:|---|
| UART TX | P0.14 | 115200 baud |
| UART RX | P0.08 | Pulled up in the pin control group |
| AT2401C TX enable | P0.07 | Active high |
| AT2401C RX enable | P0.06 | Active high |
| SPIS1 SCK | P0.28 | Slave |
| SPIS1 MISO | P0.15 | Slave transmit to ESP32 |
| SPIS1 MOSI | P0.16 | Slave receive from ESP32 |
| SPIS1 CSN | P0.20 | Slave chip select |
| Data-ready INT | P0.03 | Output; firmware drives it high when TX is armed |

The console uses `uart0`; the SPI transport uses the device-tree node
`spi1`, configured as `nordic,nrf-spis`.

`INT_PIN` is not defined in devicetree. It is hard-coded as P0.03:

- Asserting: P0.03 goes high after the 32-byte TX buffer is armed.
- Deasserting: P0.03 goes low from the SPI completion callback.
- Timeout: P0.03 is forced low and the packet is requeued.

### 3.2 AT2401C RF front end

The AT2401C GPIO nodes are named `at2401c_txen` and `at2401c_rxen`.
Listening mode is:

```text
TXEN P0.07 = low
RXEN P0.06 = high
```

The source initializes RX mode before enabling the BLE scanner. A
`at2401c_set_tx()` helper is not currently implemented; TX mode can be enabled
by the corresponding GPIO helper values if transmit functionality is later
added.

The AT2401C is not involved in SPI transfers.

### 3.3 nRF52840 validation board

The `nrf52840dk_nrf52840.overlay` defines only SPIS1:

| Function | Pin |
|---|---:|
| SPIS1 SCK | P0.29 |
| SPIS1 MISO | P0.02 |
| SPIS1 MOSI | P1.15 |
| SPIS1 CSN | P1.13 |
| Data-ready INT | P0.03 |

The nRF52840 build is a hardware/flash-fit validation target. It does not
define the AT2401C or UART overlay from the nRF52820 overlay.

## 4. Build environment and commands

The recorded build cache uses NCS v3.4.1 and Zephyr at
`/home/pika/ncs/v3.4.1/zephyr`. The comment at the top of `main.c` mentioning
NCS v3.2.1 is stale.

### 4.1 nRF52820

From the repository root:

```bash
west build -b nrf52833dk/nrf52820 -d build \
  -- -DEXTRA_DTC_OVERLAY_FILE=nrf52833dk_nrf52820.overlay

west flash -d build
west debug -d build
```

Alternatively, use nRF Connect for VS Code with the workspace application
setting in `.vscode/settings.json`.

### 4.2 nRF52840 validation target

```bash
west build -b nrf52840dk/nrf52840 -d build_1 \
  -- -DEXTRA_DTC_OVERLAY_FILE=nrf52840dk_nrf52840.overlay

west flash -d build_1
```

The output files are under:

- `build/BLE_nRF_100tag/zephyr/zephyr.{elf,hex,bin,map}`
- `build_1/BLE_nRF_100tag/zephyr/zephyr.{elf,hex,bin,map}`

## 5. CMake and Kconfig

`CMakeLists.txt` requires CMake 3.20 and adds `src/main.c` to the `app`
target.

The active settings in `prj.conf` are:

| Setting | Value | Role |
|---|---|---|
| `CONFIG_BT` | y | Enable Bluetooth |
| `CONFIG_BT_OBSERVER` | y | Enable passive scan support |
| `CONFIG_BT_CENTRAL` | n | Disable connection/central role |
| `CONFIG_BT_EXT_ADV` | y | Enable extended advertising/scan support |
| `CONFIG_BT_PHY_UPDATE` | y | Enable PHY update support |
| `CONFIG_BT_EXT_ADV_CODING_SELECTION` | y | Controller coded-PHY selection |
| `CONFIG_BT_CTLR_PHY_CODED` | y | Enable coded-PHY controller |
| `CONFIG_PSA_CRYPTO` | y | Enable PSA cryptography API |
| `CONFIG_PSA_WANT_ALG_ECB_NO_PADDING` | y | Enable AES-ECB with no padding |
| `CONFIG_PSA_WANT_KEY_TYPE_AES` | y | Enable PSA AES keys |
| `CONFIG_HEAP_MEM_POOL_SIZE` | 512 | Small application heap |
| `CONFIG_SERIAL` / console options | y | Console/UART support |
| `CONFIG_SPI` | y | SPI framework |
| `CONFIG_SPI_ASYNC` | y | Async SPI completion callback |
| `CONFIG_SPI_SLAVE` | y | SPIS role |
| `CONFIG_GPIO` | y | INT and AT2401C control |
| `CONFIG_PM` / `CONFIG_PM_DEVICE` | n | Keep power management disabled |
| `CONFIG_MAIN_STACK_SIZE` | 1024 | Main thread stack |
| `CONFIG_SYSTEM_WORKQUEUE_STACK_SIZE` | 1024 | System work queue stack |
| `CONFIG_MPSL` | y | Nordic multiprotocol radio support |
| `CONFIG_CLOCK_CONTROL_NRF_K32SRC_RC` | y | LF RC clock source |

Many BT RX stack, central, and data-length settings are disabled or commented
out in `prj.conf`; the generated `.config` may still contain derived values
from enabled Bluetooth subsystems.

## 6. Advertising payload recognition

The source requires both an exact 29-byte payload and an exact nine-byte prefix:

```text
02 01 05 19 16 50 4C 52 45
  |  |  |  |  |  `-- tag family bytes: 52 45 ("RE")
  |  |  |  |  `----- 4C 50 ("LP")
  |  |  |  `------- AD type 0x16
  |  |  `---------- AD length/type data
  |  `------------- 0x19
  `---------------- 0x01
```

The 20 remaining bytes are:

| Offset in payload | Offset after prefix | Size | Field |
|---|---:|---:|---|
| 9-10 | 0-1 | 2 | Raw battery bytes |
| 11-12 | 2-3 | 2 | Random value bytes |
| 13-28 | 4-19 | 16 | AES-encrypted plaintext ID |

`AD_PREFIX`, `AD_TOTAL_LEN`, and `TAG_PAYLOAD_LEN` are compile-time constants.
Any payload of another length or with a mismatched prefix is rejected in
`device_found()` before allocating crypto work.

`bt_le_scan_start()` is configured for passive scanning on coded PHY.

## 7. Crypto protocol

The fixed root key is a 16-byte array:

```text
00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f
```

For a two-byte random value `R`, the firmware:

1. Reconstructs the advertisement random according to
   `RANDOM_BIG_ENDIAN` (`0` by default; little-endian interpretation).
2. XORs it with `0xC0DE`.
3. Creates a 16-byte zero-filled block.
4. Places the two XOR result bytes at block bytes 0 and 1.
5. AES-ECB-encrypts the block with the root key to obtain the session key.
6. AES-ECB-decrypts the 16-byte advertisement cipher with the session key.
7. Exposes the resulting plaintext to the presence logic.

Conceptually:

```text
session_key = AES128_ECB_encrypt(ROOT_KEY, LE(random XOR 0xC0DE))
tag_id      = AES128_ECB_decrypt(session_key, cipher)
```

The implementation uses PSA:

- `psa_import_key()` for one 128-bit AES key.
- `PSA_ALG_ECB_NO_PADDING`.
- `psa_cipher_encrypt()` for root-key/session-key derivation.
- `psa_cipher_decrypt()` for ciphertext ID recovery.
- `psa_destroy_key()` after each operation.

All PSA keys are ephemeral handles and are destroyed after use.

### 7.1 TI reversal mode

`TI_LL_REVERSES` is `1`, but the TI byte-reversal helpers are currently
commented out. Root key and cipher arrays are passed to PSA in packet order.
The random block is explicitly assembled in little-endian form.

If a tag decoder returns invalid IDs while the scan format and random bytes
match, compare real AES vectors and adjust `RANDOM_BIG_ENDIAN`,
`TI_LL_REVERSES`, key bytes, and block byte order together. Do not change one
side only.

### 7.2 Authentication limitation

AES-ECB in this scheme has no authentication or integrity check. `id_plausible()`
currently always returns `true`, so any correctly sized/structured packet can
yield a device ID. This also means random payload corruption can create false
IDs.

For production use, add a tag-side and receiver-side authenticity mechanism
such as a MAC or CRC/magic field. The receiver must whitelist or validate the
plaintext with a backward-compatible format change.

## 8. Device presence table

Constants:

| Constant | Value |
|---|---:|
| `MAX_DEVICES` | 200 |
| `PRESENCE_TIMEOUT_S` | 90 seconds |
| `CLEANUP_PERIOD_S` | 1 second |
| `CRYPTO_POOL_SIZE` | 8 |

Each table entry contains:

```c
uint8_t  device_id[16];
uint32_t last_seen_s;
uint8_t  slot;
bool     active;
```

The structure is `__packed`, and each entry is assigned a stable slot equal to
its table index. Expiration:

1. Reads `k_uptime_get_32()` once per main-loop pass.
2. Converts milliseconds to seconds.
3. Locks `dev_mutex`.
4. Checks every active entry.
5. If elapsed time is at least 90 seconds, marks the entry inactive.
6. Enqueues a `PKT_GONE` packet.

Presence timeout resolution is one second because cleanup runs once per second.
The exact elapsed time can be up to roughly 91 seconds depending on loop timing
and scheduling.

On a new ID, `find_or_alloc()` searches the table and then returns the first
inactive slot. On a repeated ID it updates `last_seen_s` but does not send
another `NEW` event.

## 9. Concurrency and work queues

The scan callback runs quickly and only:

1. Rejects a mismatched advertisement.
2. Allocates a crypto work item.
3. Copies the address, RSSI, and 20-byte payload.
4. Submits the item to the crypto work queue.

The crypto work queue:

- Stack: 2560 bytes.
- Cooperative priority: 6.
- Pool: 8 work items.
- Protects pool ownership with `pool_mutex` and an explicit `in_use` flag.

The crypto work handler decrypts and updates the device table. The SPI sender
has a separate cooperative thread:

- Stack: 1024 bytes.
- Priority: 7.
- Queue: 16 packets.
- Packet alignment: 4 bytes.

The priorities are:

```text
crypto work queue = 6
SPI TX thread     = 7
```

This does not mean the crypto queue always completes before SPI work; numeric
ordering follows the Zephyr cooperative scheduling convention.

## 10. SPI slave transport

### 10.1 Packet layout

`struct spi_packet` is packed and is exactly 32 bytes:

| Offset | Size | Name | Meaning |
|---:|---:|---|---|
| 0 | 1 | `type` | `0x01` NEW, `0x02` GONE |
| 1 | 1 | `slot` | 0-199 |
| 2-17 | 16 | `id` | Raw binary decrypted device ID |
| 18 | 1 | `rssi` | Signed RSSI; NEW only |
| 19 | 1 | `addr_type` | BLE address type; NEW only |
| 20-25 | 6 | `addr` | BLE address bytes; NEW only |
| 26-27 | 2 | `batt` | Raw two-byte battery payload |
| 28-31 | 4 | `reserved` | Reserved zero-filled bytes |

The C layout is:

```c
struct spi_packet {
    uint8_t  type;
    uint8_t  slot;
    uint8_t  id[16];
    int8_t   rssi;
    uint8_t  addr_type;
    uint8_t  addr[6];
    uint8_t  batt[2];
    uint8_t  reserved[4];
} __packed;
```

ESP32 parsing must use the exact offsets above. Do not rely on C padding:
the firmware explicitly removes padding.

For `PKT_GONE`, `type`, `slot`, and `id` are meaningful. The remaining bytes
are generally not meaningful and arrive as zero.

### 10.2 SPI transfer handshake

The SPI TX thread:

1. Reads a packet from `spi_msgq`.
2. Copies it into the 32-byte TX buffer.
3. Arms `spi_transceive_cb()` for 32 TX and 32 RX bytes.
4. Raises P0.03 to signal the ESP32.
5. Waits up to five seconds on `spis_sem`.
6. The completion callback clears P0.03 and gives the semaphore.

If the callback does not complete within five seconds:

- P0.03 is deasserted.
- The packet is requeued.
- A warning is printed.

If the async transfer returns an error:

- The packet is requeued.
- The thread sleeps 50 ms.

The queue is 16 entries and is nonblocking for producers. Queue-full `NEW`
events are dropped; `GONE` events are also dropped by the same check.

The RX buffer receives 32 bytes even though this firmware primarily sends
data. Those bytes are not currently interpreted.

## 11. Startup sequence

`main()` performs the following:

1. Initializes all crypto work items and their `in_use` flags.
2. Starts the crypto work queue.
3. Initializes the 200-entry presence table.
4. Initializes the SPIS1 and P0.03 GPIO.
5. Initializes PSA cryptography.
6. Initializes AT2401C GPIO and forces RX mode.
7. Enables the Zephyr Bluetooth stack.
8. Starts passive coded-PHY scanning.
9. Runs `expire_old_devices()` every second indefinitely.

Startup failures print an error and return nonzero.

## 12. Runtime logging

`VERBOSE_LOGS` is `1` in the current source. With it enabled:

- `#` is printed for each accepted advertisement before work submission.
- `PRESENCE slot=... rssi=...` is printed for every matched presence update.
- INT assertion and packet transfer status are printed.

It can be set to `0` to reduce UART traffic and CPU load.

Important logs:

```text
NEW  slot=XX rssi=...
GONE slot=XX
WARN: crypto pool exhausted
WARN: device table full
WARN: spi queue full, NEW slot=...
WARN: spi queue full, GONE slot=...
WARN: timeout slot=... — requeueing
SPIS transfer error: ...
```

The battery and decrypted ID debug block is commented out. Enable it only
temporarily because it can overwhelm the console under traffic.

## 13. Recorded build sizes

The latest nRF52820 entries in `build/build.log` (2026-10-16) report:

```text
FLASH: 99244 B / 256 KB (37.86%)
RAM:   32176 B / 32 KB  (98.19%)
RAM headroom: approximately 592 B
```

An earlier nRF52820 entry in the same log reports:

```text
FLASH: 77956 B / 256 KB (29.74%)
RAM:   27436 B / 32 KB  (83.73%)
```

The latest nRF52840 validation entry reports:

```text
FLASH: 113660 B / 1 MB
RAM:   34864 B / 256 KB
```

Build size is a snapshot. Rebuild the current source and inspect the final linker
output instead of relying on checked-in build artifacts.

The nRF52820 result is close to the 32 KB limit. Any increase in:

- `MAX_DEVICES`
- `CRYPTO_POOL_SIZE`
- `SPI_QUEUE_DEPTH`
- thread stacks
- Bluetooth RX buffers
- console verbosity or logging buffers

must be checked by relinking.

## 14. RAM design and scaling

The static presence table is approximately:

```text
200 x sizeof(packed beacon_entry)
```

The packed entry contains 16 ID bytes, four timestamp bytes, one slot byte,
and one bool. Its exact compiler layout should remain checked against
`BUILD_ASSERT` and linker results.

The current source uses bounded static pools instead of heap objects:

- 200 beacon entries.
- 8 crypto work items.
- 16 queued SPI packets.
- 2560-byte crypto work stack.
- 1024-byte SPI TX stack.

The 512-byte application heap is enabled, but the source does not explicitly
allocate from it in the active path.

For additional RAM, consider:

1. Lowering `SPI_QUEUE_DEPTH`.
2. Lowering `CRYPTO_POOL_SIZE` only after saturation testing.
3. Lowering `MAX_DEVICES` only if the product limit permits it.
4. Setting `VERBOSE_LOGS=0`.
5. Disabling console/Kconfig features if UART is not required.
6. Measuring thread high-water marks before reducing stacks.
7. Reviewing the generated ELF map, not just the total RAM percentage.

## 15. Known implementation caveats

The guide intentionally identifies the following source caveats:

1. **Decrypted ID is not copied to `id[]` in `tag_decode()`**

   `psa_cipher_decrypt()` writes plaintext to `out`, but `tag_decode()` currently
   returns only `id_plausible(out)` and never copies `out` to the `id` output
   argument. As a result, `crypto_work_handler()` receives the uninitialized
   `id` array. The stale optimized-RAM document predates this defect and does
   not describe it.

   A correct implementation must add:

   ```c
   memcpy(id, out, DEVICE_ID_LEN);
   return id_plausible(id);
   ```

   This is the highest-priority functional fix before trusting presence tracking.

2. **No MAC/authentication**

   AES-ECB and `id_plausible()` provide no authenticity.

3. **TI reversal configuration is unverified**

   `TI_LL_REVERSES` and the tag AES wrapper behavior must be checked against
   the actual TI implementation.

4. **Scanner only; no transmit**

   The AT2401C TX helper is not used. Coded-PHY scanning is active, but BLE
   transmit is not an implemented path.

5. **AT2401C RF frontend did not improve range consistently**

   Testing showed that the AT2401C external RF frontend did not provide a
   meaningful or repeatable range improvement. Its receive/transmit behavior
   was inconsistent, and it adds GPIO control, RF matching, and board
   complexity without a reliable benefit.

   **The next hardware revision should not use AT2401C or any external RF
   frontend circuit.** Keep the RF section simple and use the nRF52820/nRF52833
   radio directly. The firmware for a next-version board should remove the
   AT2401C nodes and TX/RX GPIO initialization.

6. **Battery is raw**

   The two battery bytes are forwarded unchanged. Their unit/encoding is tag
   firmware-dependent.

7. **NRF52840 overlay differs**

   UART and AT2401C settings are not in the nRF52840 overlay.

8. **Existing RAM notes are outdated**

   `docs/nrf52820_ram_optimization.md` contains a 29,996-byte/27,772-byte
   claimed result that does not match the latest recorded `build/build.log`.

## 16. Troubleshooting

### No advertisements are recognized

Check:

- The advertising payload is exactly 29 bytes.
- The first nine bytes match `AD_PREFIX`.
- Coded PHY is enabled on the tag and receiver.
- `CONFIG_BT_CTLR_PHY_CODED=y` is active.
- AT2401C RXEN/TXEN are connected and initialized correctly.
- The 32.768 kHz clock and MPSL configuration are valid.

### Decryption produces wrong or changing IDs

Verify with an AES-128 test vector:

- Correct root key bytes.
- Correct random interpretation.
- Correct `random XOR 0xC0DE`.
- Correct 16-byte block.
- Correct session-key derivation.
- Correct cipher/key ordering.
- PSA is operating in ECB/no-padding mode.

Also verify TI `LL_Encrypt()` reversal behavior before changing random and
key code.

### Device table or presence behavior is wrong

Until the `tag_decode()` output copy is fixed, compare decrypted IDs in
`crypto_work_handler()` before relying on slots. Then check:

- `PRESENCE_TIMEOUT_S`.
- Cleanup loop sleep.
- Device ID stability.
- `MAX_DEVICES`.

### SPI packets are missing

Check P0.03 wiring and ESP32 edge handling, SPIS pin assignments, clock phase,
byte order, and the 32-byte packet length. Watch for:

```text
WARN: timeout slot=...
WARN: spi queue full...
SPIS transfer error...
```

The ESP32 must complete the SPIS transaction while P0.03 is asserted.

### Linker is near RAM limit

Rebuild and inspect the map:

```bash
west build -b nrf52833dk/nrf52820 -d build \
  -- -DEXTRA_DTC_OVERLAY_FILE=nrf52833dk_nrf52820.overlay

nrfutil toolchain-manager env --as-script
```

Then inspect `build/BLE_nRF_100tag/zephyr/zephyr.map` and
`build/BLE_nRF_100tag/zephyr/zephyr.elf`. Remove build artifacts only if they
are not needed for reproducibility.

## 17. Extension checklist

Before adding features:

- Add backward-compatible version fields to SPI and tag payload formats.
- Reserve or use `reserved[4]` explicitly rather than silently relying on
  zero-filled data.
- Add a MAC or cryptographic authenticity field.
- Increase `MAX_DEVICES` and recalculate static RAM.
- Add queue and crypto-pool counters.
- For the next board revision, omit AT2401C and other external RF frontend
  circuitry.
- Define board-specific data-ready and SPI pins in overlays rather than
  hard-coding P0.03.
- Add focused hardware tests for exact SPIS byte order and timeout behavior.

# nRF52820 RAM and Memory Notes

The nRF52820 target has 32 KB RAM, so static pools and stack sizes must be
checked whenever the firmware capacity or enabled subsystems change.

For the complete architecture, protocol, and pin reference, see
[TECHNICAL_GUIDE.md](TECHNICAL_GUIDE.md).

## Recorded build results

The latest nRF52820 entry in `build/build.log`, recorded on 2026-10-16 for
`nrf52833dk/nrf52820`, reports:

```text
FLASH: 99244 B / 256 KB  (37.86%)
RAM:   32176 B / 32 KB   (98.19%)
```

This leaves approximately 592 bytes of reported RAM headroom. An earlier entry
in the same log reports 27,436 bytes RAM and 77,956 bytes flash, but build
configuration and source state may differ.

## Current static memory contributors

| Contributor | Current setting |
|---|---:|
| Presence devices | 200 entries |
| Crypto work pool | 8 items |
| SPI message queue | 16 x 32-byte packets |
| Crypto work queue stack | 2560 bytes |
| SPI TX thread stack | 1024 bytes |
| Main stack | 1024 bytes |
| System workqueue stack | 1024 bytes |
| Application heap pool | 512 bytes |

The presence entry is:

```c
uint8_t  device_id[16];
uint32_t last_seen_s;
uint8_t  slot;
bool     active;
```

It is marked `__packed` to avoid padding.

The source does not currently allocate its crypto work or SPI packets from the
512-byte application heap.

## RAM-saving decisions already present

1. **Single periodic expiry pass**

   The 200-device table uses timestamps and one main-loop pass every second
   instead of a separate delayable work item per device.

2. **Binary 32-byte SPI packets**

   Events contain a 16-byte binary ID and binary address fields instead of
   formatted ASCII text.

3. **Bounded crypto work pool**

   Eight work items are reused. An explicit `in_use` flag prevents a pending
   item from being reused while it is still owned by the crypto queue.

4. **Packed device table**

   Device entries use `__packed` to eliminate padding between fields.

5. **Small production stacks**

   The crypto stack is 2560 bytes, the SPI stack is 1024 bytes, the main stack
   is 1024 bytes, and the system workqueue stack is 1024 bytes.

6. **No central-role RAM**

   `CONFIG_BT_CENTRAL=n`; the firmware uses observer/passive scan functionality.

7. **Small application heap**

   `CONFIG_HEAP_MEM_POOL_SIZE=512`. The active firmware does not use heap
   allocation for the crypto work or SPI packet pools.

8. **Optional verbose logging**

   `VERBOSE_LOGS` is `1` in the current source. Set it to `0` to remove frequent
   accepted-advertisement and presence logs.

9. **AT2401C RX initialization**

   The RF front end is initialized once for listening rather than maintaining
   a transmit state or large FEM structures.

## Current tradeoffs

- The latest nRF52820 link is close to the 32 KB RAM limit.
- The SPI queue is 16 entries, not 64.
- The crypto pool is 8 items.
- Presence expiration resolves once per second.
- Verbose logging is enabled by default in the source.
- AES-ECB calls have no authentication and import/destroy PSA keys per block.
- The decrypted ID is not copied to the output argument in `tag_decode()` in
  the current source; this may invalidate presence tracking until corrected.

## Rebuilding and checking fit

```bash
west build -b nrf52833dk/nrf52820 -d build \
  -- -DEXTRA_DTC_OVERLAY_FILE=nrf52833dk_nrf52820.overlay

grep -E "Memory region|FLASH:|RAM:" build/build.log
```

Also inspect:

- `build/BLE_nRF_100tag/zephyr/zephyr.map`
- `build/BLE_nRF_100tag/zephyr/zephyr.elf`
- `build/BLE_nRF_100tag/zephyr/zephyr.stat`

## If RAM must be reduced

1. Set `VERBOSE_LOGS=0`.
2. Reduce `SPI_QUEUE_DEPTH` from 16, then test for sustained traffic.
3. Reduce `CRYPTO_POOL_SIZE` only after a saturation test.
4. Reduce `MAX_DEVICES` only if the product requirement permits it.
5. Disable serial console features if they are not required.
6. Measure real thread high-water marks before reducing stack sizes.
7. Examine the ELF map for unexpectedly large static Bluetooth or PSA areas.
8. Avoid reducing stacks below the first tested traffic and crypto peak.

## If RAM headroom is still needed

Run a controlled 100-200 tag test and observe:

- `WARN: crypto pool exhausted`
- `WARN: device table full`
- `WARN: spi queue full`
- `WARN: timeout slot=...`
- `SPIS transfer error`

Each warning indicates a capacity or peer-timing issue rather than a static
linkage result. Increase a pool or queue only after confirming it is not
already consuming enough RAM headroom to threaten the 32 KB limit.

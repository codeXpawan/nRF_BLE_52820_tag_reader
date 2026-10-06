# nRF52820 RAM Optimization Notes

This project was originally written for the nRF52840, then moved to the
nRF52820. The nRF52820 has much less RAM, so the firmware was optimized to keep
support for about 100-200 BLE tags while fitting in 32 KB RAM.

## Latest Build Result

After optimization, the nRF52820 build linked successfully:

```text
FLASH: 77528 B / 256 KB  (29.57%)
RAM:   29996 B / 32 KB   (91.54%)
```

Approximate RAM headroom: 2772 bytes.

## Main Optimizations

1. Replaced per-device timeout work items

   The old device table stored one `struct k_work_delayable` per tag. With
   `MAX_DEVICES = 200`, this consumed a large amount of static RAM.

   The optimized version stores one `last_seen_s` timestamp per device and uses
   one periodic cleanup pass from the main loop. This keeps the same presence
   timeout behavior with much lower RAM use.

2. Shrunk the SPI packet from 64 bytes to 32 bytes

   The old packet sent ASCII hex strings for the tag ID and MAC address. The new
   packet sends binary fields directly. This reduces:

   - SPI TX buffer size
   - SPI RX buffer size
   - SPI message queue memory
   - CPU time spent formatting strings

3. Reduced SPI queue memory

   The SPI queue now stores 64 binary packets of 32 bytes each. This keeps useful
   burst capacity while using much less RAM than the old 100 x 64-byte queue.

4. Removed heap allocation from OMAC

   `omac_t()` no longer uses `k_malloc()`/`k_free()` for small temporary buffers.
   It now uses a bounded stack buffer. This allowed the heap pool to be reduced
   significantly.

5. Reused the AES key handle

   The old AES block function imported and destroyed the PSA key for every AES
   block. The optimized code imports the AES key once after `psa_crypto_init()`
   and reuses the key handle. This reduces crypto overhead during high BLE
   traffic.

6. Reduced thread and system stack sizes

   The following stack-related settings were reduced:

   - `CONFIG_BT_RX_STACK_SIZE=2048`
   - `CONFIG_MAIN_STACK_SIZE=1024`
   - `CONFIG_SYSTEM_WORKQUEUE_STACK_SIZE=1024`
   - `SPI_TX_STACK=1024`
   - `CRYPTO_STACK_SIZE=2560`

7. Disabled central role

   The firmware only scans advertisements, so `CONFIG_BT_CENTRAL=n` is used.
   Observer mode remains enabled.

8. Removed UART async transport from the active code path

   UART message buffers, UART thread stack, and formatted UART output were
   removed from the active firmware. SPI is now the active transport.

9. Reduced log overhead

   Very frequent logs, such as presence and per-SPI-transfer logs, are gated by
   `VERBOSE_LOGS`. It is currently set to `0`. `NEW`, `GONE`, and warning logs
   still remain.

   UART console output still requires these Kconfig options:

   ```text
   CONFIG_SERIAL=y
   CONFIG_CONSOLE=y
   CONFIG_UART_CONSOLE=y
   CONFIG_PRINTK=y
   ```

   These match the working advertiser project in
   `/home/pika/Practice/advertiser`. The UART pins are defined in the nRF52820
   overlay as P0.14 TX and P0.08 RX.

10. Packed device table entries

   `struct beacon_entry` is packed to avoid padding overhead across 200 device
   entries.

11. Fixed crypto work pool ownership

   The crypto work pool now uses an explicit `in_use` flag instead of relying on
   `k_work_is_pending()`. This avoids reusing a work item while it is still being
   processed, which is important under heavy advertisement traffic.

12. Added AT2401C front-end control

   The nRF52820 overlay defines AT2401C control GPIOs:

   - `at2401c_txen`: P0.07, active high
   - `at2401c_rxen`: P0.06, active high

   During BLE listening/scanning, the firmware sets RX mode:

   ```text
   RXEN = high
   TXEN = low
   ```

   A TX-mode helper is present for future BLE transmit paths:

   ```text
   TXEN = high
   RXEN = low
   ```

   The current firmware uses passive BLE scanning, so it initializes the AT2401C
   to RX mode before Bluetooth scanning starts. SPI transfers to the ESP32 do not
   use the AT2401C TX path because the AT2401C controls the BLE RF front end, not
   the SPI bus.

## Current SPI Packet Format

The SPI packet is now 32 bytes and binary. The ESP32 side must read exactly
`SPI_PKT_SIZE` bytes and parse this layout:

```c
struct spi_packet {
    uint8_t type;       // 0x01 = NEW, 0x02 = GONE
    uint8_t slot;       // 0-199 with current MAX_DEVICES
    uint8_t id[16];     // raw binary tag ID
    int8_t  rssi;       // signed RSSI
    uint8_t addr_type;  // BLE address type
    uint8_t addr[6];    // BLE address bytes
    uint8_t reserved[6];
} __packed;
```

For `GONE` packets, `type`, `slot`, and `id[16]` are valid. RSSI and address
fields are not meaningful.

## Important Runtime Warnings

Watch these logs during traffic tests:

```text
WARN: crypto pool exhausted
WARN: device table full
WARN: timeout slot=... requeueing
SPIS transfer error: ...
```

If `crypto pool exhausted` appears during 100-200 tag tests, increase
`CRYPTO_POOL_SIZE` carefully and check RAM again. If SPI timeout/requeue logs
appear often, the ESP32 is not reading packets quickly enough or the interrupt
handshake needs tuning.

## Current Tradeoffs

- RAM usage is now acceptable but still tight at about 91.54%.
- The SPI queue was reduced to save RAM. It should still handle bursts because
  only `NEW` and `GONE` events are queued, not every presence advertisement.
- Presence expiry resolution is one second because cleanup runs once per second.
- Per-presence logs are disabled by default to avoid slowing down scanning and
  crypto work during high traffic.

## Future Optimization Ideas

If more RAM is needed later:

1. Reduce `SPI_QUEUE_DEPTH` from 64 to 48 or 32.
2. Reduce `MAX_DEVICES` only if the product requirement allows it.
3. Replace PSA ECB calls with a smaller AES backend if available and verified.
4. Disable unused Zephyr console/logging features if serial console is not
   needed.
5. Enable stack usage measurement temporarily, then trim stack sizes based on
   measured high-water marks.
6. Add counters for matched advertisements, decrypt successes, crypto pool
   exhaustion, SPI queue drops, and table full events.
7. If active scanning, advertising, or BLE connection transmit is added later,
   call the AT2401C TX/RX helpers around the actual BLE radio TX/RX state or
   replace the manual GPIO handling with Zephyr/NCS FEM integration.

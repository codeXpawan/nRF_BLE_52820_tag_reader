# nRF BLE 100-Tag Reader

This Nordic nRF Connect SDK / Zephyr firmware passively scans BLE advertisements,
recognizes TI-stack-compatible 29-byte tag payloads, AES-decrypts a 16-byte tag
ID, tracks up to 200 devices, and sends binary `NEW`/`GONE` events to an ESP32
over an SPI slave interface.

> **Hardware note:** The AT2401C RF frontend did not provide a meaningful,
> consistent range improvement in testing and should not be included in the
> next hardware revision. Keep the next version simple: no external RF frontend
> circuit; use the nRF52820/nRF52833 radio directly.

## Documentation

- [Complete technical guide](docs/TECHNICAL_GUIDE.md)
- [nRF52820 RAM optimization notes](docs/nrf52820_ram_optimization.md)

## Quick build

```bash
export ZEPHYR_BASE=/path/to/ncs/v3.4.1/zephyr

west build -b nrf52833dk/nrf52820 -d build \
  -- -DEXTRA_DTC_OVERLAY_FILE=nrf52833dk_nrf52820.overlay

west flash -d build
```

For the nRF52840 DK validation target:

```bash
west build -b nrf52840dk/nrf52840 -d build_1 \
  -- -DEXTRA_DTC_OVERLAY_FILE=nrf52840dk_nrf52840.overlay

west flash -d build_1
```

The primary source is [src/main.c](src/main.c). See the
[technical guide](docs/TECHNICAL_GUIDE.md) for the advertisement format,
decryption scheme, SPI packet layout, timing, memory, pinout, troubleshooting,
and extension points.

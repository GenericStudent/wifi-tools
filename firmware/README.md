# wifi-collector ESP sensor mesh (ESP32-C3)

A mesh of ESP32-C3 "super mini" boards that sniff 802.11, reconstruct WPA/WPA2
4-way handshakes across the 2.4 GHz band in parallel, and feed them to
`wifi-collector --coordinator` over USB. The collector cracks them and can lock its
capture radio onto the resulting channel.

- **Coordinator**: the one board plugged into the laptop over USB. It **also
  sniffs** (it is a full sensor on its own channel slice) and, on top of that,
  talks the text line protocol to the laptop and polls the other sensors over
  I2C, merging their handshakes with its own.
- **Sensors**: the other boards, daisy-chained to the coordinator by **5V, GND,
  SDA, SCL**. Each self-registers on the I2C bus and is assigned a channel slice.

See [PROTOCOL.md](PROTOCOL.md) for both the USB line protocol and the inter-ESP
I2C register protocol.

## Wiring

```
  laptop ──USB── [COORDINATOR] ──┬─ 5V ──┬── [SENSOR] ──┬─ 5V ──┬── [SENSOR] ...
                              ├─ GND ─┤              ├─ GND ─┤
                              ├─ SDA ─┤              ├─ SDA ─┤   (GPIO3)
                              └─ SCL ─┘              └─ SCL ─┘   (GPIO4)
```

Add 4.7 kΩ pull-ups from SDA and SCL to 3V3 somewhere on the bus. Override the
pins with `-DI2C_SDA=<n> -DI2C_SCL=<n>` in `platformio.ini` if yours differ.

## Build & flash (PlatformIO)

The first build downloads the ESP32-C3 toolchain + Arduino framework (~300 MB).

```sh
cd firmware
pio run                              # build all environments
pio run -e coordinator -t upload        # flash the USB board as coordinator
pio run -e sensor   -t upload        # flash each sensor board
pio device monitor                   # watch the coordinator's serial output
```

`pio` lives at `~/.platformio/penv/bin/pio` on this machine.

The default `auto` environment decides its role at boot (USB connected =>
coordinator). During bring-up, flashing the explicit `coordinator` / `sensor`
environments is more predictable.

## Run with the collector

```sh
# coordinator board enumerated as e.g. /dev/ttyACM0
sudo wifi-collector -i wlan0 --coordinator /dev/ttyACM0
```

The collector shows a **mesh** panel (online ESP count + per-node channel/state/
handshake count). When a mesh handshake cracks, it offers to pin local
collection onto that AP's channel — press **y** to lock, **n** to keep hopping.

# Makefile for the ESP32-C3 sensor-mesh firmware.
#
#   make                 # build all environments (auto, coordinator, sensor)
#   make coordinator     # flash the USB board as the COORDINATOR
#   make sensor          # flash a board as a SENSOR
#   make auto            # flash the auto-detect image (role decided at boot)
#   make logs            # watch the coordinator's serial output (Ctrl-] to quit)
#   make list            # list connected serial devices
#   make clean           # remove build output
#
# Override the port or board when needed, e.g.:
#   make coordinator PORT=/dev/ttyACM1
#
# Uploads retry once: after esptool resets the board it re-enumerates, and the
# udev ACL can briefly lag (EIO/EACCES). A second attempt almost always sticks.

PIO  ?= $(HOME)/.platformio/penv/bin/pio
PORT ?= /dev/ttyACM0
BAUD ?= 115200

# pick pio from PATH if the penv copy isn't there
ifeq ($(wildcard $(PIO)),)
PIO := pio
endif

RETRY = ($(1)) || { echo ">> upload failed, retrying in 3s..."; sleep 3; $(1); }

.PHONY: all build coordinator sensor auto logs monitor list clean

all: build

build:
	$(PIO) run

coordinator:
	$(call RETRY,$(PIO) run -e coordinator -t upload --upload-port $(PORT))

sensor:
	$(call RETRY,$(PIO) run -e sensor -t upload --upload-port $(PORT))

auto:
	$(call RETRY,$(PIO) run -e auto -t upload --upload-port $(PORT))

logs monitor:
	$(PIO) device monitor -p $(PORT) -b $(BAUD)

list:
	$(PIO) device list

clean:
	$(PIO) run -t clean

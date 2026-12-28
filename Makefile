# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Y.A.C. (yalcer)
# Project: NetBee OS (https://github.com/yalcer/NetBee)
#
# NetBee OS Top-Level Build Wrapper
BUILDROOT_DIR := $(CURDIR)/buildroot-2026.11
EXTERNAL_DIR  := $(CURDIR)/netbee-external
OUTPUT_DIR    := $(CURDIR)/output
DEFCONFIG     := netbee_rpi5_defconfig

BR_MAKE := $(MAKE) -C $(BUILDROOT_DIR) O=$(OUTPUT_DIR) BR2_EXTERNAL=$(EXTERNAL_DIR)

.PHONY: help defconfig build bundle ota-keys legal-info menuconfig linux-menuconfig savedefconfig qemu clean distclean

help:
	@echo "NetBee OS (Raspberry Pi 5 Router/Firewall) Build Targets:"
	@echo "  make defconfig        - Load $(DEFCONFIG) into output/"
	@echo "  make build            - Build full A/B SD card image (output/images/sdcard.img)"
	@echo "  make ota-keys         - Generate local RAUC signing keypair + public keyring"
	@echo "  make bundle           - Build signed RAUC OTA update bundle (output/images/*.raucb)"
	@echo "  make legal-info       - Export Buildroot license manifest & source compliance archive"
	@echo "  make qemu             - Boot NetBee OS in QEMU ARM64 (SSH:2222, Hive HTTPS:8443)"
	@echo "  make menuconfig       - Customize Buildroot packages & settings"
	@echo "  make linux-menuconfig - Customize Linux kernel configuration"
	@echo "  make savedefconfig    - Save current config back to $(DEFCONFIG)"
	@echo "  make clean            - Clean Buildroot build directory"
	@echo "  make distclean        - Remove entire output/ directory for a clean rebuild"

defconfig:
	$(BR_MAKE) $(DEFCONFIG)

NPROC := $(shell nproc)

build:
	@if ls -d "$(OUTPUT_DIR)"/build/netbeed-* >/dev/null 2>&1; then \
		rm -rf "$(OUTPUT_DIR)/target/usr/share/netbee/web"; \
		$(BR_MAKE) netbeed-dirclean; \
	fi
	@if ls -d "$(OUTPUT_DIR)"/build/netbee-flowd-* >/dev/null 2>&1; then \
		rm -f "$(OUTPUT_DIR)"/build/netbee-flowd-*/.stamp_rsynced \
		      "$(OUTPUT_DIR)"/build/netbee-flowd-*/.stamp_built \
		      "$(OUTPUT_DIR)"/build/netbee-flowd-*/.stamp_*installed; \
	fi
	@if ls -d "$(OUTPUT_DIR)"/build/netbee-dhcpd-* >/dev/null 2>&1; then \
		rm -f "$(OUTPUT_DIR)"/build/netbee-dhcpd-*/.stamp_rsynced \
		      "$(OUTPUT_DIR)"/build/netbee-dhcpd-*/.stamp_built \
		      "$(OUTPUT_DIR)"/build/netbee-dhcpd-*/.stamp_*installed; \
	fi
	@if ls -d "$(OUTPUT_DIR)"/build/netbee-dnsd-* >/dev/null 2>&1; then \
		rm -f "$(OUTPUT_DIR)"/build/netbee-dnsd-*/.stamp_rsynced \
		      "$(OUTPUT_DIR)"/build/netbee-dnsd-*/.stamp_built \
		      "$(OUTPUT_DIR)"/build/netbee-dnsd-*/.stamp_*installed; \
	fi
	$(BR_MAKE) -j$(NPROC)

menuconfig:
	$(BR_MAKE) menuconfig

linux-menuconfig:
	$(BR_MAKE) linux-menuconfig

savedefconfig:
	$(BR_MAKE) savedefconfig BR2_DEFCONFIG=$(EXTERNAL_DIR)/configs/$(DEFCONFIG)

qemu:
	bash $(CURDIR)/scripts/run-qemu.sh

ota-keys:
	bash $(CURDIR)/scripts/rauc-gen-keys.sh

bundle:
	bash $(CURDIR)/scripts/build-rauc-bundle.sh

legal-info:
	$(BR_MAKE) legal-info

clean:
	$(BR_MAKE) clean

distclean:
	rm -rf $(OUTPUT_DIR)


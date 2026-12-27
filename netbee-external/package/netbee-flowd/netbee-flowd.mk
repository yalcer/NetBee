# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Y.A.C. (yalcer)
# Project: NetBee OS (https://github.com/yalcer/NetBee)
#
################################################################################
#
# netbee-flowd
#
################################################################################

NETBEE_FLOWD_VERSION = 0.3.6
NETBEE_FLOWD_SITE = $(NETBEE_FLOWD_PKGDIR)/src
NETBEE_FLOWD_SITE_METHOD = local
NETBEE_FLOWD_LICENSE = AGPL-3.0-only
NETBEE_FLOWD_LICENSE_FILES = LICENSE
NETBEE_FLOWD_DEPENDENCIES = host-rustc libbpf
# Exclude the Linux BPF ELF bytecode object from Buildroot's AArch64 arch check
NETBEE_FLOWD_BIN_ARCH_EXCLUDE = /usr/lib/netbee/

define NETBEE_FLOWD_COPY_LICENSE_FILE
	$(INSTALL) -D -m 0644 $(NETBEE_FLOWD_PKGDIR)/../../../LICENSE $(@D)/LICENSE
endef
NETBEE_FLOWD_POST_RSYNC_HOOKS += NETBEE_FLOWD_COPY_LICENSE_FILE

# Compile both the TC eBPF kernel object (via host clang -target bpf) and the
# zero-crate pure-Rust userspace daemon linked against Buildroot's libbpf.
define NETBEE_FLOWD_BUILD_CMDS
	clang -target bpf -O2 -g -Wall -Werror \
		-I$(STAGING_DIR)/usr/include \
		-I$(STAGING_DIR)/usr/include/bpf \
		-c $(@D)/bpf/flowd_tc.bpf.c \
		-o $(@D)/flowd_tc.bpf.o
	$(TARGET_MAKE_ENV) $(PKG_CARGO_ENV) \
		RUSTFLAGS="-L native=$(STAGING_DIR)/usr/lib -l dylib=bpf" \
		$(HOST_DIR)/bin/cargo build --offline --release --manifest-path $(@D)/Cargo.toml \
			--target $(RUSTC_TARGET_NAME)
endef

define NETBEE_FLOWD_INSTALL_TARGET_CMDS
	$(INSTALL) -D -m 0755 $(@D)/target/$(RUSTC_TARGET_NAME)/release/netbee-flowd \
		$(TARGET_DIR)/usr/sbin/netbee-flowd
	$(INSTALL) -D -m 0644 $(@D)/flowd_tc.bpf.o \
		$(TARGET_DIR)/usr/lib/netbee/flowd_tc.bpf.o
endef

define NETBEE_FLOWD_INSTALL_INIT_SYSV
	$(INSTALL) -D -m 0755 $(NETBEE_FLOWD_PKGDIR)/S44netbee-flowd \
		$(TARGET_DIR)/etc/init.d/S44netbee-flowd
endef

$(eval $(generic-package))

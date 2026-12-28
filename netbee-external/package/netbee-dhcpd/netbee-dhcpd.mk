# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Y.A.C. (yalcer)
# Project: NetBee OS (https://github.com/yalcer/NetBee)
#
################################################################################
#
# netbee-dhcpd
#
################################################################################

NETBEE_DHCPD_VERSION = 0.4.0
NETBEE_DHCPD_SITE = $(NETBEE_DHCPD_PKGDIR)/../netbee-dns-suite
NETBEE_DHCPD_SITE_METHOD = local
NETBEE_DHCPD_LICENSE = AGPL-3.0-only
NETBEE_DHCPD_LICENSE_FILES = LICENSE
NETBEE_DHCPD_DEPENDENCIES = host-rustc

define NETBEE_DHCPD_COPY_LICENSE_FILE
	$(INSTALL) -D -m 0644 $(NETBEE_DHCPD_PKGDIR)/../../../LICENSE $(@D)/LICENSE
endef
NETBEE_DHCPD_POST_RSYNC_HOOKS += NETBEE_DHCPD_COPY_LICENSE_FILE

define NETBEE_DHCPD_BUILD_CMDS
	$(TARGET_MAKE_ENV) $(PKG_CARGO_ENV) \
		$(HOST_DIR)/bin/cargo build --offline --release \
			--manifest-path $(@D)/Cargo.toml \
			-p netbee-dhcpd \
			--target $(RUSTC_TARGET_NAME)
endef

define NETBEE_DHCPD_INSTALL_TARGET_CMDS
	$(INSTALL) -D -m 0755 $(@D)/target/$(RUSTC_TARGET_NAME)/release/netbee-dhcpd \
		$(TARGET_DIR)/usr/sbin/netbee-dhcpd
	$(INSTALL) -D -m 0600 $(NETBEE_DHCPD_PKGDIR)/dhcp.default.json \
		$(TARGET_DIR)/etc/netbee/dhcp.json
	$(INSTALL) -D -m 0644 $(NETBEE_DHCPD_PKGDIR)/dhcp.default.json \
		$(TARGET_DIR)/usr/share/netbee/dhcp.default.json
	mkdir -p $(TARGET_DIR)/var/lib/netbee-dhcp
endef

define NETBEE_DHCPD_INSTALL_INIT_SYSV
	$(INSTALL) -D -m 0755 $(NETBEE_DHCPD_PKGDIR)/S84netbee-dhcpd \
		$(TARGET_DIR)/etc/init.d/S84netbee-dhcpd
endef

$(eval $(generic-package))

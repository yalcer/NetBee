# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Y.A.C. (yalcer)
# Project: NetBee OS (https://github.com/yalcer/NetBee)
#
################################################################################
#
# netbee-dnsd
#
################################################################################

NETBEE_DNSD_VERSION = 0.5.0
NETBEE_DNSD_SITE = $(NETBEE_DNSD_PKGDIR)/../netbee-dns-suite
NETBEE_DNSD_SITE_METHOD = local
NETBEE_DNSD_LICENSE = AGPL-3.0-only
NETBEE_DNSD_LICENSE_FILES = LICENSE
NETBEE_DNSD_DEPENDENCIES = host-rustc openssl ca-certificates

define NETBEE_DNSD_COPY_LICENSE_FILE
	$(INSTALL) -D -m 0644 $(NETBEE_DNSD_PKGDIR)/../../../LICENSE $(@D)/LICENSE
endef
NETBEE_DNSD_POST_RSYNC_HOOKS += NETBEE_DNSD_COPY_LICENSE_FILE

define NETBEE_DNSD_BUILD_CMDS
	$(TARGET_MAKE_ENV) $(PKG_CARGO_ENV) \
		RUSTFLAGS="-L native=$(STAGING_DIR)/usr/lib" \
		$(HOST_DIR)/bin/cargo build --offline --release \
			--manifest-path $(@D)/Cargo.toml \
			-p netbee-dnsd \
			--target $(RUSTC_TARGET_NAME)
endef

define NETBEE_DNSD_INSTALL_TARGET_CMDS
	$(INSTALL) -D -m 0755 $(@D)/target/$(RUSTC_TARGET_NAME)/release/netbee-dnsd \
		$(TARGET_DIR)/usr/sbin/netbee-dnsd
	$(INSTALL) -D -m 0600 $(NETBEE_DNSD_PKGDIR)/dns.default.json \
		$(TARGET_DIR)/etc/netbee/dns.json
	$(INSTALL) -D -m 0644 $(NETBEE_DNSD_PKGDIR)/dns.default.json \
		$(TARGET_DIR)/usr/share/netbee/dns.default.json
	$(INSTALL) -D -m 0644 $(NETBEE_DNSD_PKGDIR)/../netbee-dns-suite/catalog/blocked-services.json \
		$(TARGET_DIR)/usr/share/netbee/blocked-services.json
	mkdir -p $(TARGET_DIR)/var/lib/netbee-dns/filters
endef

define NETBEE_DNSD_INSTALL_INIT_SYSV
	$(INSTALL) -D -m 0755 $(NETBEE_DNSD_PKGDIR)/S85netbee-dnsd \
		$(TARGET_DIR)/etc/init.d/S85netbee-dnsd
endef

$(eval $(generic-package))

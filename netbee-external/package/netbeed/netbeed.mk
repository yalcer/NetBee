# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Y.A.C. (yalcer)
# Project: NetBee OS (https://github.com/yalcer/NetBee)
#
################################################################################
#
# netbeed
#
################################################################################

NETBEED_VERSION = 0.4.6
NETBEED_SITE = $(NETBEED_PKGDIR)/src
NETBEED_SITE_METHOD = local
NETBEED_LICENSE = AGPL-3.0-only
NETBEED_LICENSE_FILES = LICENSE

define NETBEED_COPY_LICENSE_FILE
	$(INSTALL) -D -m 0644 $(NETBEED_PKGDIR)/../../../LICENSE $(@D)/LICENSE
endef
NETBEED_POST_RSYNC_HOOKS += NETBEED_COPY_LICENSE_FILE
NETBEED_GOMOD = github.com/yalcer/netbee/netbeed
NETBEED_BUILD_TARGETS = .
NETBEED_GO_ENV = CGO_ENABLED=0
NETBEED_LDFLAGS = -s -w -X main.version=$(NETBEED_VERSION)

define NETBEED_INSTALL_TARGET_CMDS
	$(INSTALL) -D -m 0755 $(@D)/bin/netbeed $(TARGET_DIR)/usr/bin/netbeed
	$(INSTALL) -D -m 0600 $(NETBEED_PKGDIR)/netbeed.json \
		$(TARGET_DIR)/etc/netbee/netbeed.json
	mkdir -p $(TARGET_DIR)/usr/share/netbee/web
	rm -rf $(TARGET_DIR)/usr/share/netbee/web/assets
	$(INSTALL) -D -m 0644 $(NETBEED_PKGDIR)/../../../hive/index.html \
		$(TARGET_DIR)/usr/share/netbee/web/index.html
	cp -a $(NETBEED_PKGDIR)/../../../hive/assets \
		$(TARGET_DIR)/usr/share/netbee/web/assets
	find $(TARGET_DIR)/usr/share/netbee/web -type f \( -name '*.js' -o -name '*.css' -o -name '*.html' -o -name '*.svg' \) -size +1024c -exec gzip -9 -k -f {} +
	$(INSTALL) -D -m 0644 $(NETBEED_PKGDIR)/../../../LICENSE \
		$(TARGET_DIR)/usr/share/licenses/netbee/LICENSE
	$(INSTALL) -D -m 0644 $(NETBEED_PKGDIR)/../../../NOTICE \
		$(TARGET_DIR)/usr/share/licenses/netbee/NOTICE
	$(INSTALL) -D -m 0644 $(NETBEED_PKGDIR)/../../../THIRD_PARTY_LICENSES.md \
		$(TARGET_DIR)/usr/share/licenses/netbee/THIRD_PARTY_LICENSES.md
	mkdir -p $(TARGET_DIR)/usr/share/licenses/netbee/LICENSES
	$(INSTALL) -m 0644 $(NETBEED_PKGDIR)/../../../LICENSES/*.txt \
		$(TARGET_DIR)/usr/share/licenses/netbee/LICENSES/
endef

define NETBEED_INSTALL_INIT_SYSV
	$(INSTALL) -D -m 0755 $(NETBEED_PKGDIR)/S90netbeed \
		$(TARGET_DIR)/etc/init.d/S90netbeed
endef

$(eval $(golang-package))

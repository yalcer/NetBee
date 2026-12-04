include $(sort $(wildcard $(BR2_EXTERNAL_NETBEE_PATH)/package/*/*.mk))

# Disable RAUC's deprecated OpenSSL PKCS#11 ENGINE path (OpenSSL 3.x deprecates
# ENGINE_* APIs and NetBee uses standard PEM ECDSA signing keys/keyrings)
# without touching upstream buildroot-2026.08.2/package/rauc/rauc.mk.
RAUC_CONF_OPTS += -Dpkcs11_engine=false
HOST_RAUC_CONF_OPTS += -Dpkcs11_engine=false


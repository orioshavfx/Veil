#!/bin/sh
# Removing the package removes the TUN helper as well: the kill switch rules first, then the units and files.
# An upgrade keeps them. A test in crates/veil-helper/src/linux.rs keeps this equal to `uninstall_script`.
set -e
[ "$1" = remove ] || exit 0
[ -e /etc/systemd/system/dev.veil.helper.service ] || [ -e /etc/systemd/system/dev.veil.killswitch-boot.service ] || exit 0
# The helper's own uninstall script:
systemctl stop dev.veil.helper.service 2>/dev/null || [ ! -e /etc/systemd/system/dev.veil.helper.service ] || exit 1; rm -f '/var/lib/veil-helper/killswitch.json' || exit 1; N=/usr/sbin/nft; [ -x "$N" ] || N=/sbin/nft; if [ -x "$N" ]; then printf '%s' 'table inet veil
delete table inet veil
' | "$N" -f - || exit 1; fi; if [ -e /etc/systemd/system/dev.veil.killswitch-boot.service ]; then systemctl disable dev.veil.killswitch-boot.service || exit 1; fi; if [ -e /etc/systemd/system/dev.veil.helper.service ]; then systemctl disable dev.veil.helper.service || exit 1; fi; rm -f /etc/systemd/system/dev.veil.helper.service /etc/systemd/system/dev.veil.killswitch-boot.service /usr/local/libexec/veil-helper /run/dev.veil.helper.sock || exit 1; systemctl daemon-reload 2>/dev/null || true

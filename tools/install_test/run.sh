#!/bin/sh
#
# Lugh - The Directory
#
# Copyright (C) 2026 Tom Cully <mail@tomcully.com>
# Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
#

#
# Installs a published release from the tomcully.com apt repository and uses it as the README says:
#
#   run.sh x.y.z
#
# Run it as root in a throwaway Debian trixie with systemd running (container.sh starts one): it
# makes a directory, binds port 443, and purges the package at the end.

set -eu

VERSION=$1
HERE=$(cd "$(dirname "$0")" && pwd)
ISSUER=https://localhost
export DEBIAN_FRONTEND=noninteractive

say() { echo "install-test: $*"; }
fail() {
    say "FAILED: $*"
    systemctl status --no-pager lugh || true
    journalctl --no-pager -u lugh | tail -n 100
    exit 1
}
get() { curl -fsS --cacert /etc/lugh/tls/cert.pem "$ISSUER$1"; }
wait_ready() {
    tries=0
    until get /ready >/dev/null 2>&1; do
        tries=$((tries + 1))
        [ "$tries" -lt 60 ] || fail "not ready a minute after $1"
        sleep 1
    done
}

say "install $VERSION for $(dpkg --print-architecture)"
apt-get update
apt-get install -y --no-install-recommends ca-certificates curl openssl g++ cmake ninja-build
curl -fsSLo /etc/apt/sources.list.d/tomcully.sources https://tomcully.com/apt/tomcully.sources
apt-get update
apt-get install -y --no-install-recommends "lugh=$VERSION" "lugh-dev=$VERSION" "lugh-topics-dev=$VERSION"
lugh-node --version | grep -qF "lugh-node $VERSION " || fail "lugh-node says it is $(lugh-node --version)"
if systemctl is-enabled --quiet lugh || systemctl is-active --quiet lugh; then fail "enabled or running before it was set up"; fi

say "first use: the certificate, the issuer, the keyring"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj /CN=localhost \
    -addext subjectAltName=DNS:localhost -keyout /etc/lugh/tls/key.pem -out /etc/lugh/tls/cert.pem 2>/dev/null
chgrp lugh /etc/lugh/tls/key.pem /etc/lugh/tls/cert.pem
chmod 0640 /etc/lugh/tls/key.pem /etc/lugh/tls/cert.pem
sed -i "s|^  issuer: .*|  issuer: \"$ISSUER\"|" /etc/lugh/config.yaml
# init shows root's password on standard error, once: kept out of the log, and shown only if init fails,
# when there is no directory for it to open.
if ! runuser -u lugh -- lugh-node init 2>/root/init.err >/root/master-key; then
    cat /root/init.err
    fail "init"
fi
systemd-creds encrypt --name=lugh-master-key - /etc/credstore.encrypted/lugh-master-key </root/master-key
rm -f /root/master-key /root/init.err

say "the service"
systemctl enable --now lugh || fail "start"
wait_ready "the start"
get /health
echo
get /.well-known/openid-configuration | grep -qF "\"issuer\":\"$ISSUER\"" || fail "discovery does not name the issuer"
get / | grep -qi "<!doctype html" || fail "the dashboard is not served"
systemctl reload lugh || fail "reload"
systemctl restart lugh || fail "restart"
wait_ready "a restart"
systemctl stop lugh
[ "$(systemctl show -p Result --value lugh)" = success ] || fail "the stop was not clean"

say "a program on lugh-dev, and one on lugh-topics-dev"
cmake -S "$HERE" -B /root/consumer -G Ninja -DCMAKE_BUILD_TYPE=Release -DLUGH_VERSION="$VERSION"
cmake --build /root/consumer -j "${JOBS:-1}"
/root/consumer/relying_party
/root/consumer/broker

say "purge"
apt-get purge -y lugh
[ ! -e /etc/lugh ] || fail "purge left /etc/lugh"
[ -e /var/lib/lugh/keyring ] || fail "purge took the directory's keyring"

say "passed: $VERSION for $(dpkg --print-architecture)"

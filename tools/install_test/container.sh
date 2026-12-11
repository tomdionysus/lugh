#!/bin/sh
#
# Lugh - The Directory
#
# Copyright (C) 2026 Tom Cully <mail@tomcully.com>
# Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
#

#
# run.sh in a clean debian:trixie container with systemd as its first process, removed at the end:
#
#   container.sh x.y.z
#
# The container is privileged, which systemd needs to apply the unit's sandbox. CPUS limits its processors.

set -eu

VERSION=$1
HERE=$(cd "$(dirname "$0")" && pwd)
NAME=lugh-install-test-$$

trap 'docker rm -f "$NAME" >/dev/null 2>&1 || true' EXIT
trap 'exit 1' INT TERM

docker run -d --name "$NAME" --privileged --cgroupns=private --tmpfs /run --tmpfs /tmp --cpus "${CPUS:-1}" \
    -v "$HERE:/install_test:ro" debian:trixie \
    sh -c 'apt-get update && apt-get install -y --no-install-recommends systemd systemd-sysv && exec /sbin/init' >/dev/null

tries=0
until docker exec "$NAME" systemctl is-system-running 2>/dev/null | grep -qE 'running|degraded'; do
    tries=$((tries + 1))
    if [ "$tries" -ge 180 ]; then
        docker logs "$NAME" | tail -n 50
        echo "install-test: systemd did not start"
        exit 1
    fi
    sleep 1
done

docker exec -e JOBS="${CPUS:-1}" "$NAME" /install_test/run.sh "$VERSION"

#!/bin/sh
set -eu

die() {
    printf '%s\n' "$*" >&2
    exit 1
}

[ "$#" -eq 1 ] || die "Usage (as root): sh install.sh https://certs.example.com"
base=${1%/}
case "$base" in
    *[![:graph:]]*) die "Specify the HTTPS origin of the CertPost server." ;;
esac
printf '%s\n' "$base" | grep -Eq '^https://([a-zA-Z0-9.-]+|\[[0-9A-Fa-f:.]+\])(:[0-9]+)?$' ||
    die "Specify the HTTPS origin of the CertPost server."
[ "$(uname -s)" = Linux ] || die "This installer requires Linux."
[ "$(id -u)" = 0 ] || die "Run the installer as root."
case "$(uname -m)" in
    x86_64|amd64) arch=amd64 ;;
    aarch64|arm64) arch=arm64 ;;
    *) die "Unsupported Linux architecture: $(uname -m)" ;;
esac
command -v curl >/dev/null 2>&1 || die "Install curl first."

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
trap 'exit 1' HUP INT TERM

download() {
    curl -q -fsS --proto '=https' --location --max-redirs 0 \
        --connect-timeout 15 --max-time 180 "$base/downloads/$1" -o "$work/$1"
    [ -s "$work/$1" ] || die "Empty download: $1"
}

binary=cert-client-linux-$arch
download "$binary"
download config.example.yaml
systemd=false
if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
    download cert-client.service
    download cert-client.timer
    systemd=true
fi

install -d -m 0755 /usr/local/bin
install -d -m 0700 /etc/cert-client /var/lib/cert-client
install -m 0755 "$work/$binary" /usr/local/bin/cert-client
if [ ! -e /etc/cert-client/config.yaml ] && [ ! -e /etc/cert-client/config.json ]; then
    sed "s|^server_url:.*|server_url: $base|" "$work/config.example.yaml" > "$work/config.yaml"
    install -m 0600 "$work/config.yaml" /etc/cert-client/config.yaml
fi
if [ ! -e /etc/cert-client/token ]; then
    install -m 0600 /dev/null /etc/cert-client/token
fi
if [ "$systemd" = true ]; then
    install -m 0644 "$work/cert-client.service" "$work/cert-client.timer" /etc/systemd/system/
    systemctl daemon-reload
fi

printf '%s\n' 'Save your client key to /etc/cert-client/token and edit the config in /etc/cert-client.'
printf '%s\n' 'Test the configuration with: /usr/local/bin/cert-client sync'
if [ "$systemd" = true ]; then
    printf '%s\n' 'Enable and start cert-client.timer, or schedule the sync command with cron.'
fi

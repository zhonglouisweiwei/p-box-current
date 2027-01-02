#!/usr/bin/env bash
# P-BOX v3.2.9 appliance installer
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"

activate=false
root=''
case "${1:-}" in
  "") ;;
  --root)
    if [[ $# != 2 || "$2" != /* || "$2" = / ]]; then
      echo 'Usage: install.sh --root /absolute/staging/path' >&2
      exit 2
    fi
    root="${2%/}"
    ;;
  --activate)
    if [[ $# != 1 ]]; then exit 2; fi
    activate=true
    ;;
  *)
    echo 'Usage: install.sh [--root /absolute/staging/path | --activate]' >&2
    exit 2
    ;;
esac

sha256sum --check --quiet SHA256SUMS
if [[ -z "$root" ]]; then
  if (( EUID != 0 )); then
    echo 'Run as root on the target P-BOX appliance.' >&2
    exit 1
  fi
  if systemctl is-active --quiet p-box.service; then
    echo 'Stop p-box.service during your maintenance window before installing.' >&2
    exit 1
  fi
fi

app_dir="$root/opt/p-box"
site="$root/etc/nginx/sites-enabled/p-box"
mkdir -p -- "$app_dir" "$(dirname -- "$site")"
if [[ -e "$site" && ! -L "$site" ]]; then
  echo 'Resolve the existing regular P-BOX Nginx site file before installing.' >&2
  exit 1
fi

install -m 755 app/p-box "$app_dir/p-box"
install -m 755 app/start.sh "$app_dir/start.sh"
install -m 644 app/VERSION "$app_dir/VERSION"
cp -a app/bin app/data app/scripts "$app_dir/"
install -m 755 app/data/cores/sing-box "$app_dir/scripts/sing-box-shim.sh"
install -m 755 app/data/cores/mihomo "$app_dir/scripts/mihomo-shim.sh"
frontend_dir="$app_dir/frontend-20261204"
mkdir -p -- "$frontend_dir" "$app_dir/public"
cp -a app/frontend/. "$frontend_dir/"
cp -a app/public/. "$app_dir/public/"
# Keep downloadable copies separate from the installed core executables.
download_dir="$app_dir/core-downloads"
mkdir -p -- "$download_dir"
publish_core_archive() {
  local source="$1" name="$2" temporary
  temporary="$(mktemp "$download_dir/.$name.XXXXXXXX")"
  if ! gzip -n -c -- "$source" > "$temporary"; then
    rm -f -- "$temporary"
    return 1
  fi
  chmod 644 "$temporary"
  mv -fT -- "$temporary" "$download_dir/$name"
}
publish_core_archive app/data/cores/sing-box-1.12.19 sing-box-pbox-1.12.19-linux-amd64.gz
publish_core_archive app/data/cores/mihomo-real mihomo-linux-amd64-v3-v1.19.34.gz
chmod 755 "$app_dir"/bin/* "$app_dir"/scripts/*.sh "$app_dir"/data/scripts/*.sh
chmod 755 "$app_dir"/data/cores/{sing-box,sing-box-1.12.19,mihomo,mihomo-real}
rm -f "$app_dir"/data/cores/sing-box-checker-*
cp -a system/etc/. "$root/etc/"
if [[ -e "$root/etc/nginx/sites-available/p-box" && ! -e "$root/etc/nginx/sites-available/pbox" && ! -L "$root/etc/nginx/sites-available/pbox" ]]; then
  ln -s p-box "$root/etc/nginx/sites-available/pbox"
fi
mkdir -p -- "$root/usr/local/sbin" "$root/usr/local/bin"
install -m 755 system/usr/local/sbin/pbox-*.py "$root/usr/local/sbin/"
install -m 755 system/usr/local/bin/pbox-* "$root/usr/local/bin/"
ln -sfn ../sites-available/p-box "$site"

if "$activate"; then
  nginx -t
  nft -c -f /etc/pbox-panel-ingress.nft
  systemctl daemon-reload
  systemctl enable --now pbox-nic-tune.service || true
  systemctl enable --now pbox-panel-ingress.service
  systemctl enable --now p-box.service pbox-core-gateway.service pbox-version-mock.service nginx.service
  systemctl reload nginx.service
  systemctl enable --now pbox-core-update.timer pbox-auto-update.timer logrotate.timer
  if [[ -f /etc/pbox-guard.conf && "$(stat -c %a /etc/pbox-guard.conf)" = 600 ]]; then
    systemctl enable --now pbox-guard.timer
  else
    echo 'Configure /etc/pbox-guard.conf with mode 0600 before enabling pbox-guard.timer.'
  fi
fi

#!/bin/sh
# Private topology and actual device settings are never read here.
set -eu
case "$1" in
  bound|renew)
    case "$ip" in
      198.18.41.*) ;;
      *) echo "refusing out-of-scope DHCP address" >&2; exit 1 ;;
    esac
    ip address replace "$ip/24" dev "$interface"
    set -- $router
    [ "$#" -gt 0 ] || exit 1
    [ "$1" = "198.18.41.1" ] || exit 1
    ip route replace default via "$1" dev "$interface"
    ;;
  deconfig)
    ip address flush dev "$interface"
    ;;
  *)
    exit 1
    ;;
esac

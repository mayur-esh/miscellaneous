#!/usr/bin/env bash
# Download Cisco CSAF (JSON)
# Falls back to CVRF (XML) when no CSAF exists (common for pre-2018 advisories).
#
# Usage:  ./fetch_cisco_csaf.sh [out_dir] [ids_file]
#   out_dir   default ./cisco_csaf
#   ids_file  optional, one advisory ID per line; default = built-in list below
#   JOBS=N    parallel downloads (default 4; keep low to avoid Cisco rate limits)
#
# Needs: bash 4+, curl, jq. 
# Optional: xmllint (validates CVRF XML).
# Output: <out_dir>/<id>.json or <id>_cvrf.xml, plus manifest.tsv (id, status, file, sha256).
set -euo pipefail

OUT="${1:-./cisco_csaf}"
IDS_FILE="${2:-}"
JOBS="${JOBS:-4}"
BASE="https://sec.cloudapps.cisco.com/security/center"

for bin in curl jq; do
  command -v "$bin" >/dev/null || { echo "missing dependency: $bin" >&2; exit 2; }
done
[[ "$JOBS" =~ ^[1-9][0-9]?$ ]] || { echo "JOBS must be 1-99" >&2; exit 2; }

mkdir -p "$OUT"
MANIFEST="$OUT/manifest.tsv"
printf 'advisory_id\tstatus\tfile\tsha256\n' > "$MANIFEST"

ids() {
  if [[ -n "$IDS_FILE" ]]; then
    [[ -r "$IDS_FILE" ]] || { echo "cannot read $IDS_FILE" >&2; exit 2; }
    grep -v '^[[:space:]]*\(#\|$\)' "$IDS_FILE"
  else
    cat <<'EOF'
cisco-sa-20040827-telnet
cisco-sa-20090818-bgp
cisco-sa-20100827-bgp
cisco-sa-20150401-dcnm
cisco-sa-20160817-asa-cli
cisco-sa-20160817-asa-snmp
cisco-sa-20160916-ikev1
cisco-sa-20170317-cmp
cisco-sa-20170629-snmp
cisco-sa-20170726-anidos
cisco-sa-20170906-ios-udp
cisco-sa-20170927-cip
cisco-sa-20170927-dhcp
cisco-sa-20170927-ike
cisco-sa-20170927-nat
cisco-sa-20170927-profinet
cisco-sa-20170927-rbip-dos
cisco-sa-20170927-vpls
cisco-sa-20171103-bgp
cisco-sa-20180207-rv13x
cisco-sa-20180307-acs2
cisco-sa-20180328-bfd
cisco-sa-20180328-dhcpr1
cisco-sa-20180328-dhcpr2
cisco-sa-20180328-dhcpr3
cisco-sa-20180328-dos
cisco-sa-20180328-ike
cisco-sa-20180328-ike-dos
cisco-sa-20180328-lldp
cisco-sa-20180328-qos
cisco-sa-20180328-slogin
cisco-sa-20180328-smi
cisco-sa-20180328-smi2
cisco-sa-20180328-snmp
cisco-sa-20180606-asaftd
cisco-sa-20190123-rv-info
cisco-sa-20190123-rv-inject
cisco-sa-20191106-sbrv-cmd-x
cisco-sa-20200205-iosxr-cdp-rce
cisco-sa-CVE-2014-2120
cisco-sa-ISE-ABP-VNSW7Tn5
cisco-sa-ac-win-path-traverse-qO4HWBsj
cisco-sa-anyconnect-dll-F26WwJW
cisco-sa-asaftd-bf-dos-vDZhLqrW
cisco-sa-asaftd-info-disclose-9eJtycMB
cisco-sa-asaftd-persist-rce-FLsNXF4h
cisco-sa-asaftd-ravpn-auth-8LyfCkeC
cisco-sa-asaftd-ro-path-KJuQhB86
cisco-sa-asaftd-tunnel-dos-s6mgkb75
cisco-sa-asaftd-vpn-dos-dzv4mQFF
cisco-sa-asaftd-websrvs-dos-X8gNucD2
cisco-sa-asaftd-webvpn-YROOTUW
cisco-sa-asaftd-webvpn-z5xP8EUB
cisco-sa-asaftd-xss-multiple-FCB3vPZe
cisco-sa-cslu-7gHMzWmw
cisco-sa-cucm-ssrf-cXPnHcW
cisco-sa-esa-afw-zqYJkjxp
cisco-sa-esa-inj-2bLVGmhX
cisco-sa-fmc-rce-NKhnULJh
cisco-sa-fmc-static-cred-BET3Cjh
cisco-sa-getvpn-rce-g8qR68sx
cisco-sa-hyperflex-rce-TjjNrkpR
cisco-sa-iosxe-webui-privesc-j22SaA4z
cisco-sa-iosxr-dvmrp-memexh-dSmpdvfz
cisco-sa-iosxr-redis-ABJyE5xK
cisco-sa-ise-unauth-rce-ZAd2GnJ6
cisco-sa-nxos-cmd-injection-xD9OhyOP
cisco-sa-onprem-fmc-authbypass-5JPp45V2
cisco-sa-sbr042-multi-vuln-ej76Pke5
cisco-sa-sd-wan-priv-E6e8tEdF
cisco-sa-sdwan-arbfw-c2rZvQ
cisco-sa-sdwan-authbp-qwCX8D4v
cisco-sa-sdwan-privesc-4uxFrdzx
cisco-sa-sdwan-rpa-EHchtZk
cisco-sa-sdwan-webauth-xr8beuuU
cisco-sa-sma-attack-N9bf4
cisco-sa-smb-mult-vuln-KA9PK6D
cisco-sa-snmp-x4LPhte
cisco-sa-voice-rce-mORhqY4b
cisco-sa-voip-phones-rce-dos-rB6EeRXs
cisco-sa-wlc-file-uplpd-rHZG9UfC
EOF
  fi
}

# Download $2 to $3 atomically. Returns non-zero on HTTP error or network failure.
get() {
  local tmp; tmp="$(mktemp "$3.XXXXXX")"
  if curl -sS --fail --compressed --proto '=https' --tlsv1.2 \
          --connect-timeout 15 --max-time 120 \
          --retry 3 --retry-delay 2 --retry-connrefused \
          -A 'csaf-fetch/1.0' -o "$tmp" "$2"; then
    mv -f "$tmp" "$3"
  else
    rm -f "$tmp"; return 1
  fi
}

sha() { if command -v sha256sum >/dev/null; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi; }

fetch() {
  local id="$1" f
  # Reject anything that is not a Cisco advisory ID (blocks path/URL injection).
  if [[ ! "$id" =~ ^cisco-sa-[A-Za-z0-9_-]{1,80}$ ]]; then
    printf '%s\tINVALID_ID\t-\t-\n' "$id" >> "$MANIFEST"; return 0
  fi

  f="$OUT/$id.json"
  if get "$id" "$BASE/contentjson/CiscoSecurityAdvisory/$id/csaf/$id.json" "$f"; then
    # Must parse as JSON and carry the expected tracking id (catches HTML error pages).
    if jq -e --arg id "$id" '.document.tracking.id == $id' "$f" >/dev/null 2>&1; then
      printf '%s\tCSAF\t%s\t%s\n' "$id" "${f##*/}" "$(sha "$f")" >> "$MANIFEST"; return 0
    fi
    mv -f "$f" "$f.invalid"
  fi

  f="$OUT/${id}_cvrf.xml"
  if get "$id" "$BASE/contentxml/CiscoSecurityAdvisory/$id/cvrf/${id}_cvrf.xml" "$f"; then
    local ok=1
    if command -v xmllint >/dev/null; then xmllint --noout --nonet "$f" 2>/dev/null || ok=0; fi
    grep -q 'cvrfdoc' "$f" || ok=0
    if (( ok )); then
      printf '%s\tCVRF\t%s\t%s\n' "$id" "${f##*/}" "$(sha "$f")" >> "$MANIFEST"; return 0
    fi
    mv -f "$f" "$f.invalid"
  fi

  printf '%s\tFAILED\t-\t-\n' "$id" >> "$MANIFEST"
}
export -f fetch get sha
export OUT BASE MANIFEST

ids | tr -d '\r' | sort -u | xargs -P "$JOBS" -I{} bash -c 'fetch "$1"' _ {}

csaf=$(grep -c $'\tCSAF\t' "$MANIFEST" || true)
cvrf=$(grep -c $'\tCVRF\t' "$MANIFEST" || true)
fail=$(grep -cE $'\t(FAILED|INVALID_ID)\t' "$MANIFEST" || true)
echo "CSAF: $csaf  CVRF: $cvrf  failed: $fail  -> $MANIFEST"
(( fail == 0 )) || { grep -E $'\t(FAILED|INVALID_ID)\t' "$MANIFEST" >&2; exit 1; }

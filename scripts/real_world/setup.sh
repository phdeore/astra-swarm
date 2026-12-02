#!/usr/bin/env bash
# Download and verify the pinned inputs for the real-world eval set (Phase 0).
#
#   scripts/real_world/setup.sh [WORKDIR]      (default: ~/astra-real-world)
#
# Fetches OTRF Security-Datasets, the Hayabusa build for this OS/CPU and hayabusa-rules at
# their pinned versions, checks the Hayabusa checksum, and downloads ET Open with
# suricata-update. Safe to re-run: existing downloads are verified, not fetched again.
# Installs nothing system-wide; it tells you how to install Suricata if it is missing.
# Then run scripts/real_world/collect.sh WORKDIR.
set -euo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source-path=SCRIPTDIR source=pins.sh
. "$HERE/pins.sh"

mkdir -p "${1:-$HOME/astra-real-world}"
W=$(cd "${1:-$HOME/astra-real-world}" && pwd)
mkdir -p "$W/src" "$W/tools" "$W/out"

checkout() {  # repo url, dir, commit
  if [ ! -d "$2/.git" ]; then git clone --filter=blob:none "$1" "$2"; fi
  git -C "$2" checkout -q "$3"
  [ "$(git -C "$2" rev-parse HEAD)" = "$3" ] || die "$2 is not at $3"
  echo "ok: $(basename "$2") at ${3:0:7}"
}
checkout "$OTRF_REPO" "$W/src/otrf" "$OTRF_COMMIT"
checkout "$RULES_REPO" "$W/tools/hayabusa-rules" "$RULES_COMMIT"

P=$(hayabusa_platform)
ZIP="hayabusa-$HAYABUSA_VERSION-$P.zip"
if [ ! -f "$W/$ZIP" ]; then
  curl -fL --proto '=https' -o "$W/$ZIP.part" \
    "https://github.com/Yamato-Security/hayabusa/releases/download/v$HAYABUSA_VERSION/$ZIP"
  mv "$W/$ZIP.part" "$W/$ZIP"
fi
[ "$(sha256_of "$W/$ZIP")" = "$(hayabusa_sha256 "$P")" ] || die "$ZIP checksum mismatch; delete it and re-run"
BIN="$W/tools/hayabusa/hayabusa-$HAYABUSA_VERSION-$P"
if [ ! -x "$BIN" ]; then
  unzip -qo "$W/$ZIP" -d "$W/tools/hayabusa"
  chmod +x "$BIN"
fi
echo "ok: Hayabusa $HAYABUSA_VERSION ($P), checksum verified"

if ! command -v suricata >/dev/null 2>&1; then
  die "Suricata $SURICATA_SERIES.x not found. Install it: $(suricata_install_hint)"
fi
v=$(suricata -V | sed -nE 's/.*version ([0-9.]+).*/\1/p')
case "$v" in "$SURICATA_SERIES".*) ;; *) die "need Suricata $SURICATA_SERIES.x, found $v. $(suricata_install_hint)" ;; esac
[ "$v" = "$SURICATA_BUILT_WITH" ] || echo "note: Suricata $v (the committed set used $SURICATA_BUILT_WITH)"
suricata_conf >/dev/null
if [ ! -f "$W/tools/suricata/rules/suricata.rules" ]; then
  suricata-update -D "$W/tools/suricata"
fi
echo "ok: Suricata $v, ET Open rules in tools/suricata/rules"
echo "next: scripts/real_world/collect.sh $W"

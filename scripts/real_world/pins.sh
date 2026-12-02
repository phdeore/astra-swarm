# shellcheck shell=bash disable=SC2034  # variables are used by the scripts that source this
# Pinned inputs and platform helpers for the real-world eval set.
# Sourced by setup.sh and collect.sh; not meant to be run on its own.
# Supported: macOS and Linux on arm64 or x86-64 (Windows: run under WSL).

OTRF_REPO=https://github.com/OTRF/Security-Datasets
OTRF_COMMIT=d9d40ef123d2c87d5d3df28c96bcab4f0faccc87
RULES_REPO=https://github.com/Yamato-Security/hayabusa-rules
RULES_COMMIT=58f8f145c65ed0bc0dcf888efde4ca9ca87ba846
HAYABUSA_VERSION=4.4.0
SURICATA_SERIES=8.0          # any 8.0.x; the set was built with 8.0.8
SURICATA_BUILT_WITH=8.0.8
APT29_ZIP_PASSWORD=infected  # published in OTRF's README next to the archives

die() { echo "error: $*" >&2; exit 3; }

# Hayabusa release asset suffix for this machine. Linux uses the static musl build so it
# runs on any distribution regardless of glibc version.
hayabusa_platform() {
  case "$(uname -s)-$(uname -m)" in
    Darwin-arm64)               echo mac-aarch64 ;;
    Darwin-x86_64)              echo mac-x64 ;;
    Linux-x86_64)               echo lin-x64-musl ;;
    Linux-aarch64|Linux-arm64)  echo lin-aarch64-musl ;;
    *) die "unsupported platform $(uname -s)-$(uname -m) (macOS/Linux on arm64 or x86-64; on Windows use WSL)" ;;
  esac
}

# SHA-256 of hayabusa-$HAYABUSA_VERSION-<platform>.zip, as published by GitHub for the
# v4.4.0 release assets.
hayabusa_sha256() {
  case "$1" in
    mac-aarch64)      echo f14ba1242b7fb67fefe02bfc7a3592486458ac853e2925f5b8712725e6253604 ;;
    mac-x64)          echo 5237f8e913f5cd9be3b60ee2b0c41121298c75aab41c73935c7d81e54f368183 ;;
    lin-x64-musl)     echo 8aacd70c1596700884ac020e9cca3225e437f4318c2a67693eb8c9c10bbdb507 ;;
    lin-aarch64-musl) echo 54eece920237cca9181328d5e67a4990068213d98eaca771a6118d575e0fe38e ;;
    *) die "no pinned checksum for Hayabusa $1" ;;
  esac
}

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1
  else shasum -a 256 "$1" | cut -d' ' -f1
  fi
}

# suricata.yaml: $SURICATA_CONF, else Homebrew's, else the usual Linux locations.
suricata_conf() {
  local c prefix=""
  command -v brew >/dev/null 2>&1 && prefix=$(brew --prefix)
  for c in "${SURICATA_CONF:-}" ${prefix:+"$prefix/etc/suricata/suricata.yaml"} \
           /etc/suricata/suricata.yaml /usr/local/etc/suricata/suricata.yaml; do
    [ -n "$c" ] && [ -f "$c" ] && { echo "$c"; return; }
  done
  die "suricata.yaml not found (set SURICATA_CONF)"
}

suricata_install_hint() {
  case "$(uname -s)" in
    Darwin) echo "brew install suricata" ;;
    Linux)  echo "Ubuntu/Debian: sudo add-apt-repository ppa:oisf/suricata-stable && sudo apt install suricata (check it is 8.0.x); other distros: https://docs.suricata.io/en/latest/install.html" ;;
  esac
}

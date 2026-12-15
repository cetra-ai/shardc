#!/bin/sh
set -eu

# Installer for prebuilt shardc release binaries.
#
# What this installer does (exact files touched):
#   - Downloads the prebuilt `shardc` binary from GitHub Releases, verifies its
#     SHA-256 checksum against `SHA256SUMS`, and installs it to
#     `~/.local/bin/shardc` (`$SHARDC_INSTALL_DIR`, or `$XDG_BIN_HOME`).
#   - Unless `--no-shim` is passed, installs a passive `cargo` PATH shim at
#     `~/.shardc/shims/cargo` (`$SHARDC_SHIM_DIR`) and prepends it to your shell
#     PATH (`.zshrc`, `.bashrc`, `.profile`, or `fish/conf.d/zz-shardc.fish`)
#     with a `# shardc` marker.
#   - Detects competing wrappers (`kache`, `sccache`) and prompts before
#     disabling them (config/rc files are backed up as `*.shardc.bak`, and
#     competing shim directories are renamed to `*.disabled-by-shardc`; use
#     `--keep-other-wrappers` to skip).
#
# Why a passive `cargo` shim instead of only `RUSTC_WRAPPER=shardc`:
#   - Plain `RUSTC_WRAPPER` only intercepts individual `rustc` calls, leaving
#     Cargo capped at your local CPU cores instead of bursting to 32-512 cloud
#     CPUs, skipping daemon prewarm & thin ./target hydration summaries, missing
#     build-level waterfall telemetry & exact DAG critical paths, and risking
#     conflicts with existing `sccache`/`kache` configs.
#   - The shim forwards `cargo ...` to `shardc cargo ...` (and falls back
#     cleanly to real `cargo` when disabled or unconfigured).
#
# How to toggle or uninstall anytime:
#   - `shardc disable` / `shardc enable` toggles the passive shim (explicit
#     `shardc cargo ...` always works).
#   - `shardc uninstall` (or `shardc uninstall --purge` to also remove config
#     in `~/.config/shardc` on Linux or `~/Library/Application Support/shardc`
#     on macOS) cleanly stops the daemon, removes the shim, strips `# shardc`
#     PATH lines from shell rc files, clears cache (`~/.cache/shardc` on Linux
#     or `~/Library/Caches/shardc` on macOS), and removes the `shardc` binary.
#
# Options:
#   --no-shim                Do not install the passive cargo PATH shim or edit shell rc files
#   --disable-other-wrappers Disable detected competing wrappers (kache/sccache) with .shardc.bak backups
#   --keep-other-wrappers    Warn about competing wrappers without prompting or modifying files
# Environment overrides:
#   SHARDC_REPO                  GitHub owner/repo (default: cetra-ai/shardc)
#   SHARDC_VERSION               Release tag vX.Y.Z or "latest" (default: latest)
#   SHARDC_DOWNLOAD_BASE_URL     Custom base URL (HTTPS, or HTTP for localhost only)
#   SHARDC_INSTALL_DIR           Target bin directory (default: $XDG_BIN_HOME or $HOME/.local/bin)
#   SHARDC_SHIM_DIR              Target cargo shim directory (default: $HOME/.shardc/shims)
#   SHARDC_NO_SHIM               Set to 1/true/yes to skip shim installation and rc edits
#   SHARDC_MODIFY_PATH           Set to 0/false/no to skip shell rc PATH updates (default: 0 in CI, 1 otherwise)
#   SHARDC_DISABLE_OTHER_WRAPPERS Set to 1/true/yes to disable, 0/false/no to keep (default: prompt on TTY)

# TTY + NO_COLOR-aware ANSI formatting (pure POSIX sh)
if [ -t 1 ] && [ -z "${NO_COLOR:-}" ] && [ "${TERM:-}" != "dumb" ]; then
  C_RESET="$(printf '\033[0m')"
  C_BOLD="$(printf '\033[1m')"
  C_DIM="$(printf '\033[2m')"
  C_ORANGE="$(printf '\033[38;5;208m')"
  C_GREEN="$(printf '\033[32m')"
  C_YELLOW="$(printf '\033[33m')"
  C_CYAN="$(printf '\033[36m')"
else
  C_RESET=""
  C_BOLD=""
  C_DIM=""
  C_ORANGE=""
  C_GREEN=""
  C_YELLOW=""
  C_CYAN=""
fi

pretty_path() {
  _pp="$1"
  if [ -n "${HOME:-}" ]; then
    case "$_pp" in
      "$HOME") printf '~\n'; return 0 ;;
      "$HOME"/*) printf '~/%s\n' "${_pp#"$HOME"/}"; return 0 ;;
    esac
  fi
  printf '%s\n' "$_pp"
}

repeat_str() {
  _rs_str="$1"
  _rs_n="$2"
  _rs_i=0
  while [ "$_rs_i" -lt "$_rs_n" ]; do
    printf '%s' "$_rs_str"
    _rs_i=$((_rs_i + 1))
  done
}

reject_multiline() {
  _rm_name="$1"
  _rm_val="$2"
  _rm_nl="$(printf '\n_')"
  _rm_nl="${_rm_nl%_}"
  _rm_cr="$(printf '\r')"
  case "$_rm_val" in
    *"$_rm_nl"*|*"$_rm_cr"*)
      printf 'error: %s must not contain newline or carriage return characters\n' "$_rm_name" >&2
      exit 1
      ;;
  esac
}

parse_bool_flag() {
  _pb_name="$1"
  _pb_val="$2"
  reject_multiline "$_pb_name" "$_pb_val"
  case "$_pb_val" in
    1|true|TRUE|yes|YES) printf '1\n' ;;
    0|false|FALSE|no|NO|"") printf '0\n' ;;
    *)
      printf 'error: invalid boolean value for %s: %s (expected 1/true/yes or 0/false/no)\n' "$_pb_name" "$_pb_val" >&2
      exit 1
      ;;
  esac
}

CLI_NO_SHIM="0"
CLI_DISABLE_OTHER_WRAPPERS=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --no-shim)
      CLI_NO_SHIM="1"
      shift
      ;;
    --disable-other-wrappers)
      CLI_DISABLE_OTHER_WRAPPERS="1"
      shift
      ;;
    --keep-other-wrappers)
      CLI_DISABLE_OTHER_WRAPPERS="0"
      shift
      ;;
    *)
      printf 'error: unknown option: %s\n' "$1" >&2
      exit 1
      ;;
  esac
done

validate_version_tag() {
  _vv_tag="$1"
  reject_multiline "release version" "$_vv_tag"
  case "$_vv_tag" in
    *..*)
      printf 'error: invalid release version (contains ".."): %s\n' "$_vv_tag" >&2
      exit 1
      ;;
  esac
  if ! printf '%s\n' "$_vv_tag" | LC_ALL=C grep -Eq '^v[0-9A-Za-z._-]+$'; then
    printf 'error: invalid release version %s (expected vX.Y.Z)\n' "$_vv_tag" >&2
    exit 1
  fi
}

REPO="${SHARDC_REPO:-cetra-ai/shardc}"
VERSION="${SHARDC_VERSION:-latest}"
RAW_BASE_URL="${SHARDC_DOWNLOAD_BASE_URL:-}"
RAW_INSTALL_DIR="${SHARDC_INSTALL_DIR:-}"
RAW_SHIM_DIR="${SHARDC_SHIM_DIR:-}"

reject_multiline "SHARDC_REPO" "$REPO"
reject_multiline "SHARDC_VERSION" "$VERSION"
reject_multiline "SHARDC_DOWNLOAD_BASE_URL" "$RAW_BASE_URL"
reject_multiline "SHARDC_INSTALL_DIR" "$RAW_INSTALL_DIR"
reject_multiline "SHARDC_SHIM_DIR" "$RAW_SHIM_DIR"

NO_SHIM="$(parse_bool_flag SHARDC_NO_SHIM "${SHARDC_NO_SHIM:-0}")"
if [ "$CLI_NO_SHIM" = "1" ]; then
  NO_SHIM="1"
fi

if [ -n "${SHARDC_MODIFY_PATH:-}" ]; then
  MODIFY_PATH="$(parse_bool_flag SHARDC_MODIFY_PATH "$SHARDC_MODIFY_PATH")"
elif [ -n "${CI:-}" ]; then
  MODIFY_PATH="0"
else
  MODIFY_PATH="1"
fi

reject_multiline "SHARDC_DISABLE_OTHER_WRAPPERS" "${SHARDC_DISABLE_OTHER_WRAPPERS:-}"
if [ -n "${SHARDC_DISABLE_OTHER_WRAPPERS:-}" ]; then
  DISABLE_OTHER_WRAPPERS="$(parse_bool_flag SHARDC_DISABLE_OTHER_WRAPPERS "$SHARDC_DISABLE_OTHER_WRAPPERS")"
else
  DISABLE_OTHER_WRAPPERS="auto"
fi
if [ -n "$CLI_DISABLE_OTHER_WRAPPERS" ]; then
  DISABLE_OTHER_WRAPPERS="$CLI_DISABLE_OTHER_WRAPPERS"
fi

case "$REPO" in
  *..*)
    printf 'error: invalid SHARDC_REPO (contains ".."): %s\n' "$REPO" >&2
    exit 1
    ;;
esac
if ! printf '%s\n' "$REPO" | LC_ALL=C grep -Eq '^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$'; then
  printf 'error: invalid SHARDC_REPO: %s (expected owner/repo)\n' "$REPO" >&2
  exit 1
fi

if [ "$VERSION" != "latest" ]; then
  validate_version_tag "$VERSION"
fi

BASE_URL=""
DOWNLOAD_PROTO=""
if [ -n "$RAW_BASE_URL" ]; then
  BASE_URL="$RAW_BASE_URL"
  while :; do
    case "$BASE_URL" in
      */) BASE_URL="${BASE_URL%/}" ;;
      *) break ;;
    esac
  done

  case "$BASE_URL" in
    *[[:space:]]*)
      printf 'error: SHARDC_DOWNLOAD_BASE_URL must not contain whitespace\n' >&2
      exit 1
      ;;
    https://*)
      if ! printf '%s\n' "$BASE_URL" | LC_ALL=C grep -Eq '^https://[^[:space:]/]+(/.*)?$'; then
        printf 'error: invalid HTTPS SHARDC_DOWNLOAD_BASE_URL: %s\n' "$BASE_URL" >&2
        exit 1
      fi
      DOWNLOAD_PROTO="https"
      ;;
    http://*)
      _after_scheme="${BASE_URL#http://}"
      _authority="${_after_scheme%%/*}"
      case "$_authority" in
        *@*)
          printf 'error: invalid HTTP SHARDC_DOWNLOAD_BASE_URL (userinfo not allowed): %s\n' "$BASE_URL" >&2
          exit 1
          ;;
      esac
      if ! printf '%s\n' "$BASE_URL" | LC_ALL=C grep -Eq '^http://(127\.0\.0\.1|localhost|\[::1\])(:[0-9]+)?(/.*)?$'; then
        printf 'error: plaintext HTTP SHARDC_DOWNLOAD_BASE_URL is only allowed for localhost (127.0.0.1, localhost, [::1]): %s\n' "$BASE_URL" >&2
        exit 1
      fi
      DOWNLOAD_PROTO="http"
      ;;
    *)
      printf 'error: unsupported SHARDC_DOWNLOAD_BASE_URL scheme (must be https:// or localhost http://): %s\n' "$RAW_BASE_URL" >&2
      exit 1
      ;;
  esac

  if [ "$VERSION" = "latest" ]; then
    printf 'error: SHARDC_VERSION=vX.Y.Z must be set explicitly when using SHARDC_DOWNLOAD_BASE_URL\n' >&2
    exit 1
  fi
fi

if [ -n "$RAW_INSTALL_DIR" ]; then
  INSTALL_DIR="$RAW_INSTALL_DIR"
elif [ -n "${XDG_BIN_HOME:-}" ]; then
  INSTALL_DIR="$XDG_BIN_HOME"
elif [ -n "${HOME:-}" ]; then
  INSTALL_DIR="$HOME/.local/bin"
else
  printf 'error: both XDG_BIN_HOME and HOME are unset; please set SHARDC_INSTALL_DIR\n' >&2
  exit 1
fi

reject_multiline "INSTALL_DIR" "$INSTALL_DIR"
while [ "$INSTALL_DIR" != "/" ]; do
  case "$INSTALL_DIR" in
    */) INSTALL_DIR="${INSTALL_DIR%/}" ;;
    *) break ;;
  esac
done

if [ -n "$RAW_SHIM_DIR" ]; then
  SHIM_DIR="$RAW_SHIM_DIR"
elif [ -n "${HOME:-}" ]; then
  SHIM_DIR="${HOME}/.shardc/shims"
else
  SHIM_DIR=""
fi

reject_multiline "SHIM_DIR" "$SHIM_DIR"
while [ "$SHIM_DIR" != "/" ] && [ -n "$SHIM_DIR" ]; do
  case "$SHIM_DIR" in
    */) SHIM_DIR="${SHIM_DIR%/}" ;;
    *) break ;;
  esac
done

OS="$(uname -s)"
ARCH="$(uname -m)"
case "$OS" in
  Linux)
    case "$ARCH" in
      x86_64|amd64) TARGET="x86_64-unknown-linux-gnu" ;;
      aarch64|arm64) TARGET="aarch64-unknown-linux-gnu" ;;
      *)
        printf 'error: unsupported Linux architecture: %s\n' "$ARCH" >&2
        exit 1
        ;;
    esac
    ;;
  Darwin)
    case "$ARCH" in
      arm64|aarch64) TARGET="aarch64-apple-darwin" ;;
      *)
        printf 'error: unsupported macOS architecture: %s (only aarch64/arm64 is supported)\n' "$ARCH" >&2
        exit 1
        ;;
    esac
    ;;
  *)
    printf 'error: unsupported operating system: %s\n' "$OS" >&2
    exit 1
    ;;
esac

if ! command -v curl >/dev/null 2>&1; then
  printf 'error: curl is required to install shardc\n' >&2
  exit 1
fi

if [ -z "$BASE_URL" ]; then
  if [ "$VERSION" = "latest" ]; then
    EFFECTIVE_URL="$(curl -fsSLI --retry 3 --proto '=https' --tlsv1.2 -o /dev/null -w '%{url_effective}' "https://github.com/${REPO}/releases/latest")"
    EFFECTIVE_URL="${EFFECTIVE_URL%%#*}"
    EFFECTIVE_URL="${EFFECTIVE_URL%%\?*}"
    while :; do
      case "$EFFECTIVE_URL" in
        */) EFFECTIVE_URL="${EFFECTIVE_URL%/}" ;;
        *) break ;;
      esac
    done
    case "$EFFECTIVE_URL" in
      */releases/tag/*)
        VERSION="${EFFECTIVE_URL##*/releases/tag/}"
        ;;
      *)
        printf 'error: could not resolve latest release tag from redirect URL: %s\n' "$EFFECTIVE_URL" >&2
        exit 1
        ;;
    esac
    validate_version_tag "$VERSION"
  fi
  BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
  DOWNLOAD_PROTO="https"
fi

download_file() {
  _df_url="$1"
  _df_dest="$2"
  if [ "$DOWNLOAD_PROTO" = "https" ]; then
    curl -fsSL --retry 3 --proto '=https' --tlsv1.2 -o "$_df_dest" "$_df_url"
  else
    curl -fsSL --proto '=http' -o "$_df_dest" "$_df_url"
  fi
}

TMP_DIR=""
TMP_INSTALL_FILE=""
TMP_SHIM_LINK=""
cleanup() {
  if [ -n "${TMP_SHIM_LINK:-}" ]; then rm -f -- "$TMP_SHIM_LINK"; fi
  if [ -n "${TMP_INSTALL_FILE:-}" ]; then rm -f -- "$TMP_INSTALL_FILE"; fi
  if [ -n "${TMP_DIR:-}" ]; then rm -rf -- "$TMP_DIR"; fi
}
trap cleanup EXIT
trap 'cleanup; exit 129' HUP
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM

TMP_DIR="$(mktemp -d)"
ARCHIVE="shardc-${VERSION}-${TARGET}.tar.gz"

printf '%sDownloading %s (%s)...%s\n' "$C_DIM" "$ARCHIVE" "$VERSION" "$C_RESET"
download_file "${BASE_URL}/${ARCHIVE}" "$TMP_DIR/$ARCHIVE"
download_file "${BASE_URL}/SHA256SUMS" "$TMP_DIR/SHA256SUMS"

EXPECTED_SHA="$(awk -v f="$ARCHIVE" '$2 == f && length($1) == 64 && $1 ~ /^[0-9a-fA-F]+$/ { print $1; found=1; exit } END { if (!found) exit 1 }' "$TMP_DIR/SHA256SUMS")" || {
  printf 'error: no valid SHA-256 entry found for %s in SHA256SUMS\n' "$ARCHIVE" >&2
  exit 1
}

if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL_SHA="$(sha256sum "$TMP_DIR/$ARCHIVE" | awk '{print $1}')"
elif command -v shasum >/dev/null 2>&1; then
  ACTUAL_SHA="$(shasum -a 256 "$TMP_DIR/$ARCHIVE" | awk '{print $1}')"
else
  printf 'error: neither sha256sum nor shasum found; refusing unverified install\n' >&2
  exit 1
fi

EXPECTED_SHA="$(printf '%s' "$EXPECTED_SHA" | LC_ALL=C tr 'A-F' 'a-f')"
ACTUAL_SHA="$(printf '%s' "$ACTUAL_SHA" | LC_ALL=C tr 'A-F' 'a-f')"

if [ -z "$ACTUAL_SHA" ] || [ "$EXPECTED_SHA" != "$ACTUAL_SHA" ]; then
  printf 'error: SHA-256 verification failed for %s\n  expected: %s\n  actual:   %s\n' "$ARCHIVE" "$EXPECTED_SHA" "$ACTUAL_SHA" >&2
  exit 1
fi

mkdir -p -- "$TMP_DIR/extract"
tar -xzf "$TMP_DIR/$ARCHIVE" -C "$TMP_DIR/extract" shardc

if [ ! -f "$TMP_DIR/extract/shardc" ] || [ -L "$TMP_DIR/extract/shardc" ]; then
  printf 'error: extracted archive did not contain a regular shardc binary\n' >&2
  exit 1
fi

mkdir -p -- "$INSTALL_DIR"
INSTALL_DIR="$(CDPATH= cd -- "$INSTALL_DIR" && pwd)"
TMP_INSTALL_FILE="$(mktemp "$INSTALL_DIR/.shardc.tmp.XXXXXX")"
cp -- "$TMP_DIR/extract/shardc" "$TMP_INSTALL_FILE"
chmod 0755 -- "$TMP_INSTALL_FILE"

if ! INSTALLED_VERSION="$("$TMP_INSTALL_FILE" --version)"; then
  printf 'error: staged binary failed --version execution check; aborting install\n' >&2
  exit 1
fi

WAS_UPGRADE="0"
if [ -x "$INSTALL_DIR/shardc" ]; then
  WAS_UPGRADE="1"
fi

mv -f -- "$TMP_INSTALL_FILE" "$INSTALL_DIR/shardc"
TMP_INSTALL_FILE=""

SHIM_INSTALLED="0"
UPDATED_RC_FILES=""
MANUAL_PATH_HINT=""
if [ "$NO_SHIM" != "1" ] && [ -n "$SHIM_DIR" ]; then
  mkdir -p -- "$SHIM_DIR"
  SHIM_DIR="$(CDPATH= cd -- "$SHIM_DIR" && pwd)"
  TMP_SHIM_LINK="$SHIM_DIR/.cargo.tmp.$$"
  rm -f -- "$TMP_SHIM_LINK"
  ln -s -- "$INSTALL_DIR/shardc" "$TMP_SHIM_LINK"
  mv -f -- "$TMP_SHIM_LINK" "$SHIM_DIR/cargo"
  TMP_SHIM_LINK=""
  SHIM_INSTALLED="1"
fi

SHELL_NAME="${SHELL:-}"
SHELL_NAME="${SHELL_NAME##*/}"

# Step 3: Detect (and optionally disable) competing kache/sccache wrappers before rc PATH updates
append_comma_item() {
  _aci_cur="$1"
  _aci_item="$2"
  if [ -n "$_aci_cur" ]; then
    printf '%s, %s' "$_aci_cur" "$_aci_item"
  else
    printf '%s' "$_aci_item"
  fi
}

append_space_item() {
  _asi_cur="$1"
  _asi_item="$2"
  case " $_asi_cur " in
    *" $_asi_item "*) printf '%s' "$_asi_cur" ;;
    *)
      if [ -n "$_asi_cur" ]; then
        printf '%s %s' "$_asi_cur" "$_asi_item"
      else
        printf '%s' "$_asi_item"
      fi
      ;;
  esac
}

backup_once() {
  _bo_file="$1"
  _bo_bak="${_bo_file}.shardc.bak"
  if [ -e "$_bo_bak" ] || [ -L "$_bo_bak" ]; then
    return 0
  fi
  if ! cp -p -- "$_bo_file" "$_bo_bak" 2>/dev/null; then
    printf 'warning: could not create backup %s; skipping edit to %s\n' "$_bo_bak" "$_bo_file" >&2
    return 1
  fi
  return 0
}

AWK_WRAPPER_HELPERS='
  function strip_outer_quotes(s,    n, q, i, c, prev, inner) {
    sub(/^[ \t]+/, "", s)
    sub(/[ \t]+$/, "", s)
    n = length(s)
    if (n < 2) return s
    q = substr(s, 1, 1)
    if (q != "\"" && q != "\047") return s
    if (substr(s, n, 1) != q) return s
    if (q == "\047") {
      if (index(substr(s, 2, n - 2), "\047") == 0) {
        return substr(s, 2, n - 2)
      }
      return s
    }
    prev = ""
    for (i = 2; i < n; i++) {
      c = substr(s, i, 1)
      if (c == "\"" && prev != "\\") {
        return s
      }
      if (c == "\\" && prev == "\\") {
        prev = ""
      } else {
        prev = c
      }
    }
    if (prev == "\\") return s
    inner = substr(s, 2, n - 2)
    gsub(/\\"/, "\"", inner)
    return inner
  }
  function first_cmd_token(s,    n, q, i, c, prev, tok) {
    sub(/^[ \t]+/, "", s)
    sub(/[ \t]+$/, "", s)
    if (s == "") return ""
    s = strip_outer_quotes(s)
    sub(/^[ \t]+/, "", s)
    sub(/[ \t]+$/, "", s)
    if (s == "") return ""
    q = substr(s, 1, 1)
    n = length(s)
    if (q == "\047") {
      i = index(substr(s, 2), "\047")
      if (i > 0) return substr(s, 2, i - 1)
      tok = substr(s, 2)
      sub(/[ \t].*$/, "", tok)
      return tok
    }
    if (q == "\"") {
      prev = ""
      for (i = 2; i <= n; i++) {
        c = substr(s, i, 1)
        if (c == "\"" && prev != "\\") {
          tok = substr(s, 2, i - 2)
          gsub(/\\"/, "\"", tok)
          return tok
        }
        if (c == "\\" && prev == "\\") {
          prev = ""
        } else {
          prev = c
        }
      }
      tok = substr(s, 2)
      sub(/[ \t].*$/, "", tok)
      return tok
    }
    sub(/[ \t].*$/, "", s)
    return s
  }
  function classify_wrapper_token(tok) {
    if (tok == "") return ""
    if (tok ~ /(^|\/)kache(\.exe)?$/ || tok ~ /(^|\/)kache\/shims(-[^\/]*)?(\/|$)/ || tok ~ /^\/usr\/lib\/kache(\/|$)/) {
      return "kache"
    }
    if (tok ~ /(^|\/)sccache(\.exe)?$/) {
      return "sccache"
    }
    return ""
  }
'

run_cargo_config_awk() {
  _rcfg_mode="$1"
  _rcfg_file="$2"
  LC_ALL=C awk -v mode="$_rcfg_mode" "$AWK_WRAPPER_HELPERS"'
    function strip_toml_comment(line,    i, n, c, prev, in_dq, in_sq) {
      in_dq = 0
      in_sq = 0
      prev = ""
      n = length(line)
      for (i = 1; i <= n; i++) {
        c = substr(line, i, 1)
        if (c == "\"" && !in_sq && prev != "\\") {
          in_dq = !in_dq
        } else if (c == "\047" && !in_dq) {
          in_sq = !in_sq
        } else if (c == "#" && !in_dq && !in_sq) {
          return substr(line, 1, i - 1)
        }
        if (c == "\\" && prev == "\\") {
          prev = ""
        } else {
          prev = c
        }
      }
      return line
    }
    function extract_toml_rhs(rhs,    rest, q, i, n, c, prev) {
      sub(/^[ \t]+/, "", rhs)
      sub(/[ \t]+$/, "", rhs)
      if (substr(rhs, 1, 1) != "{") {
        return rhs
      }
      if (!match(rhs, /(^|[{, \t])value[ \t]*=[ \t]*/)) {
        return ""
      }
      rest = substr(rhs, RSTART + RLENGTH)
      q = substr(rest, 1, 1)
      if (q == "\047") {
        i = index(substr(rest, 2), "\047")
        if (i > 0) return substr(rest, 1, i + 1)
        return ""
      }
      if (q == "\"") {
        prev = ""
        n = length(rest)
        for (i = 2; i <= n; i++) {
          c = substr(rest, i, 1)
          if (c == "\"" && prev != "\\") {
            return substr(rest, 1, i)
          }
          if (c == "\\" && prev == "\\") {
            prev = ""
          } else {
            prev = c
          }
        }
        return ""
      }
      return ""
    }
    {
      clean = strip_toml_comment($0)
      matched = 0
      if (clean ~ /^[ \t]*(rustc-wrapper|build\.rustc-wrapper|rustc-workspace-wrapper|build\.rustc-workspace-wrapper|rustdoc|build\.rustdoc|HOST_CC|HOST_CXX|CC_KNOWN_WRAPPER_CUSTOM|env\.HOST_CC|env\.HOST_CXX|env\.CC_KNOWN_WRAPPER_CUSTOM)[ \t]*=[ \t]*.+$/) {
        rhs = clean
        sub(/^[ \t]*[^=]*=[ \t]*/, "", rhs)
        kind = classify_wrapper_token(first_cmd_token(extract_toml_rhs(rhs)))
        if (kind == "kache") {
          matched = 1
          k = 1
        } else if (kind == "sccache") {
          matched = 1
          s = 1
        }
      }
      if (mode == "disable") {
        if (matched) {
          print "# disabled by shardc: " $0
        } else {
          print $0
        }
      }
    }
    END {
      if (mode == "detect") {
        if (k) print "kache"
        if (s) print "sccache"
      }
    }
  ' < "$_rcfg_file"
}

detect_cargo_config_wrappers() {
  run_cargo_config_awk "detect" "$1"
}

disable_cargo_config_wrappers() {
  _dcc_file="$1"
  if [ ! -r "$_dcc_file" ]; then
    printf 'warning: %s is not readable; skipping competing wrapper removal\n' "$_dcc_file" >&2
    return 1
  fi
  if [ ! -w "$_dcc_file" ]; then
    printf 'warning: %s is read-only; skipping competing wrapper removal\n' "$_dcc_file" >&2
    return 1
  fi
  if ! backup_once "$_dcc_file"; then
    return 1
  fi
  if run_cargo_config_awk "disable" "$_dcc_file" > "$TMP_DIR/edit.tmp"; then
    if ! (cat -- "$TMP_DIR/edit.tmp" > "$_dcc_file") 2>/dev/null; then
      printf 'warning: could not write updated %s; skipping\n' "$_dcc_file" >&2
      return 1
    fi
  else
    printf 'warning: failed to process %s; leaving untouched\n' "$_dcc_file" >&2
    return 1
  fi
  return 0
}

run_shell_rc_awk() {
  _rsrc_mode="$1"
  _rsrc_file="$2"
  LC_ALL=C awk -v mode="$_rsrc_mode" "$AWK_WRAPPER_HELPERS"'
    function strip_shell_comment(line,    i, n, c, prev, in_dq, in_sq) {
      in_dq = 0
      in_sq = 0
      prev = ""
      n = length(line)
      for (i = 1; i <= n; i++) {
        c = substr(line, i, 1)
        if (c == "\"" && !in_sq && prev != "\\") {
          in_dq = !in_dq
        } else if (c == "\047" && !in_dq) {
          in_sq = !in_sq
        } else if (c == "#" && !in_dq && !in_sq && (i == 1 || prev ~ /[ \t]/)) {
          return substr(line, 1, i - 1)
        }
        if (c == "\\" && prev == "\\") {
          prev = ""
        } else {
          prev = c
        }
      }
      return line
    }
    function classify_rc_assign(line,    clean, rhs, kind) {
      clean = strip_shell_comment(line)
      if (clean ~ /^[ \t]*(export[ \t]+)?(RUSTC_WRAPPER|RUSTC_WORKSPACE_WRAPPER|CARGO_BUILD_RUSTC_WRAPPER|CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER)=.*$/) {
        rhs = clean
        sub(/^[ \t]*(export[ \t]+)?[^=]*=/, "", rhs)
        kind = classify_wrapper_token(first_cmd_token(rhs))
        if (kind == "kache") {
          k = 1
          return 1
        }
        if (kind == "sccache") {
          s = 1
          return 1
        }
      } else if (clean ~ /^[ \t]*set[ \t]+((-[a-zA-Z]+|--[a-zA-Z-]+|--)[ \t]+)*(RUSTC_WRAPPER|RUSTC_WORKSPACE_WRAPPER|CARGO_BUILD_RUSTC_WRAPPER|CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER)[ \t]+.*$/) {
        rhs = clean
        sub(/^[ \t]*set[ \t]+((-[a-zA-Z]+|--[a-zA-Z-]+|--)[ \t]+)*(RUSTC_WRAPPER|RUSTC_WORKSPACE_WRAPPER|CARGO_BUILD_RUSTC_WRAPPER|CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER)[ \t]+/, "", rhs)
        kind = classify_wrapper_token(first_cmd_token(rhs))
        if (kind == "kache") {
          k = 1
          return 1
        }
        if (kind == "sccache") {
          s = 1
          return 1
        }
      }
      return 0
    }
    function handle_rc_line(line,    matched) {
      matched = classify_rc_assign(line)
      if (mode == "disable") {
        if (matched) {
          print "# disabled by shardc: " line
        } else {
          print line
        }
      }
    }
    function flush_buf(    i) {
      for (i = 0; i < buf_count; i++) {
        handle_rc_line(buf[i])
      }
      buf_count = 0
    }
    BEGIN {
      in_block = ""
      buf_count = 0
    }
    {
      if (in_block == "compiler") {
        if ($0 ~ /^[ \t]*# <<< kache compiler cache <<<[ \t]*$/) {
          k = 1
          in_block = ""
          buf_count = 0
          next
        }
        if ($0 ~ /^[ \t]*# >>> kache (compiler cache|test runner) >>>[ \t]*$/) {
          flush_buf()
          in_block = ($0 ~ /compiler cache/) ? "compiler" : "runner"
          buf[buf_count++] = $0
          next
        }
        buf[buf_count++] = $0
        next
      }
      if (in_block == "runner") {
        if ($0 ~ /^[ \t]*# <<< kache test runner <<<[ \t]*$/) {
          k = 1
          in_block = ""
          buf_count = 0
          next
        }
        if ($0 ~ /^[ \t]*# >>> kache (compiler cache|test runner) >>>[ \t]*$/) {
          flush_buf()
          in_block = ($0 ~ /compiler cache/) ? "compiler" : "runner"
          buf[buf_count++] = $0
          next
        }
        buf[buf_count++] = $0
        next
      }
      if ($0 ~ /^[ \t]*# >>> kache compiler cache >>>[ \t]*$/) {
        in_block = "compiler"
        buf_count = 0
        buf[buf_count++] = $0
        next
      }
      if ($0 ~ /^[ \t]*# >>> kache test runner >>>[ \t]*$/) {
        in_block = "runner"
        buf_count = 0
        buf[buf_count++] = $0
        next
      }
      handle_rc_line($0)
    }
    END {
      if (in_block != "") flush_buf()
      if (mode == "detect") {
        if (k) print "kache"
        if (s) print "sccache"
      }
    }
  ' < "$_rsrc_file"
}

detect_shell_rc_wrappers() {
  run_shell_rc_awk "detect" "$1"
}

disable_shell_rc_wrappers() {
  _drc_file="$1"
  if [ ! -r "$_drc_file" ]; then
    printf 'warning: %s is not readable; skipping competing wrapper removal\n' "$_drc_file" >&2
    return 1
  fi
  if [ ! -w "$_drc_file" ]; then
    printf 'warning: %s is read-only; skipping competing wrapper removal\n' "$_drc_file" >&2
    return 1
  fi
  if ! backup_once "$_drc_file"; then
    return 1
  fi
  if run_shell_rc_awk "disable" "$_drc_file" > "$TMP_DIR/edit.tmp"; then
    if ! (cat -- "$TMP_DIR/edit.tmp" > "$_drc_file") 2>/dev/null; then
      printf 'warning: could not write updated %s; skipping\n' "$_drc_file" >&2
      return 1
    fi
  else
    printf 'warning: failed to process %s; leaving untouched\n' "$_drc_file" >&2
    return 1
  fi
  return 0
}

CONFLICT_KACHE="0"
CONFLICT_SCCACHE="0"
HAS_DISK_CONFLICTS="0"
CONFLICT_CARGO_CFG=""
CONFLICT_SUMMARY=""
DISABLED_SUMMARY=""
KEPT_SUMMARY=""
ACTIVE_CONFLICT_ENV_VARS=""
: > "$TMP_DIR/conflict_rcs"
: > "$TMP_DIR/conflict_shims"

# 1. Cargo config detection
_cargo_home_cand=""
if [ -n "${CARGO_HOME:-}" ]; then
  _cargo_home_cand="$CARGO_HOME"
elif [ -n "${HOME:-}" ]; then
  _cargo_home_cand="$HOME/.cargo"
fi
while [ "$_cargo_home_cand" != "/" ] && [ -n "$_cargo_home_cand" ]; do
  case "$_cargo_home_cand" in
    */) _cargo_home_cand="${_cargo_home_cand%/}" ;;
    *) break ;;
  esac
done
if [ -n "$_cargo_home_cand" ]; then
  _cargo_cfg_cand=""
  if [ -f "${_cargo_home_cand}/config.toml" ]; then
    _cargo_cfg_cand="${_cargo_home_cand}/config.toml"
  elif [ -f "${_cargo_home_cand}/config" ]; then
    _cargo_cfg_cand="${_cargo_home_cand}/config"
  fi
  if [ -n "$_cargo_cfg_cand" ]; then
    if [ ! -r "$_cargo_cfg_cand" ]; then
      printf 'warning: %s is not readable; skipping competing wrapper check\n' "$_cargo_cfg_cand" >&2
    else
      _cfg_hits="$(detect_cargo_config_wrappers "$_cargo_cfg_cand" || true)"
      if [ -n "$_cfg_hits" ]; then
        HAS_DISK_CONFLICTS="1"
        CONFLICT_CARGO_CFG="$_cargo_cfg_cand"
        CONFLICT_SUMMARY="$(append_comma_item "$CONFLICT_SUMMARY" "$(pretty_path "$_cargo_cfg_cand")")"
        case "$_cfg_hits" in
          *kache*) CONFLICT_KACHE="1" ;;
        esac
        case "$_cfg_hits" in
          *sccache*) CONFLICT_SCCACHE="1" ;;
        esac
      fi
    fi
  fi
fi

# 2. Shell RC files detection
: > "$TMP_DIR/rc_candidates"
if [ -n "${ZDOTDIR:-}" ]; then
  printf '%s\n' "${ZDOTDIR}/.zshrc" >> "$TMP_DIR/rc_candidates"
elif [ -n "${HOME:-}" ]; then
  printf '%s\n' "${HOME}/.zshrc" >> "$TMP_DIR/rc_candidates"
fi
if [ -n "${HOME:-}" ]; then
  printf '%s\n' "${HOME}/.bashrc" >> "$TMP_DIR/rc_candidates"
  printf '%s\n' "${HOME}/.bash_profile" >> "$TMP_DIR/rc_candidates"
  printf '%s\n' "${HOME}/.bash_login" >> "$TMP_DIR/rc_candidates"
  printf '%s\n' "${HOME}/.profile" >> "$TMP_DIR/rc_candidates"
fi
_fish_cfg_root=""
if [ -n "${XDG_CONFIG_HOME:-}" ]; then
  _fish_cfg_root="${XDG_CONFIG_HOME}/fish"
elif [ -n "${HOME:-}" ]; then
  _fish_cfg_root="${HOME}/.config/fish"
fi
if [ -n "$_fish_cfg_root" ]; then
  printf '%s\n' "${_fish_cfg_root}/config.fish" >> "$TMP_DIR/rc_candidates"
  if [ -d "${_fish_cfg_root}/conf.d" ]; then
    for _fish_conf in "${_fish_cfg_root}/conf.d/"*.fish; do
      [ -f "$_fish_conf" ] || continue
      case "$(basename "$_fish_conf")" in
        zz-shardc.fish|shardc.fish) continue ;;
      esac
      printf '%s\n' "$_fish_conf" >> "$TMP_DIR/rc_candidates"
    done
  fi
fi

while IFS= read -r _rc_cand; do
  [ -n "$_rc_cand" ] || continue
  [ -f "$_rc_cand" ] || continue
  if [ ! -r "$_rc_cand" ]; then
    printf 'warning: %s is not readable; skipping competing wrapper check\n' "$_rc_cand" >&2
    continue
  fi
  _rc_hits="$(detect_shell_rc_wrappers "$_rc_cand" || true)"
  if [ -n "$_rc_hits" ]; then
    HAS_DISK_CONFLICTS="1"
    printf '%s\n' "$_rc_cand" >> "$TMP_DIR/conflict_rcs"
    CONFLICT_SUMMARY="$(append_comma_item "$CONFLICT_SUMMARY" "$(pretty_path "$_rc_cand")")"
    case "$_rc_hits" in
      *kache*) CONFLICT_KACHE="1" ;;
    esac
    case "$_rc_hits" in
      *sccache*) CONFLICT_SCCACHE="1" ;;
    esac
  fi
done < "$TMP_DIR/rc_candidates"

# 3. Kache shim dirs detection
if [ -n "${HOME:-}" ]; then
  for _shim_cand in "${HOME}/.local/lib/kache/shims" "${HOME}/.local/lib/kache/shims-host"; do
    if [ -d "$_shim_cand" ]; then
      HAS_DISK_CONFLICTS="1"
      CONFLICT_KACHE="1"
      printf '%s\n' "$_shim_cand" >> "$TMP_DIR/conflict_shims"
      CONFLICT_SUMMARY="$(append_comma_item "$CONFLICT_SUMMARY" "$(pretty_path "$_shim_cand")")"
    fi
  done
fi

# 4. Active shell env detection
classify_wrapper_command() {
  _cwc_val="$1"
  _cwc_tab="$(printf '\t')"
  while :; do
    case "$_cwc_val" in
      " "*|"$_cwc_tab"*) _cwc_val="${_cwc_val#?}" ;;
      *) break ;;
    esac
  done
  while :; do
    case "$_cwc_val" in
      *" "|*"$_cwc_tab") _cwc_val="${_cwc_val%?}" ;;
      *) break ;;
    esac
  done
  [ -n "$_cwc_val" ] || return 0
  case "$_cwc_val" in
    \"*\")
      _cwc_inner="${_cwc_val#\"}"
      _cwc_inner="${_cwc_inner%\"}"
      case "$_cwc_inner" in
        *\"*) ;;
        *) _cwc_val="$_cwc_inner" ;;
      esac
      ;;
    \'*\')
      _cwc_inner="${_cwc_val#\'}"
      _cwc_inner="${_cwc_inner%\'}"
      case "$_cwc_inner" in
        *\'*) ;;
        *) _cwc_val="$_cwc_inner" ;;
      esac
      ;;
  esac
  while :; do
    case "$_cwc_val" in
      " "*|"$_cwc_tab"*) _cwc_val="${_cwc_val#?}" ;;
      *) break ;;
    esac
  done
  case "$_cwc_val" in
    \"*)
      _cwc_tok="${_cwc_val#\"}"
      _cwc_tok="${_cwc_tok%%\"*}"
      ;;
    \'*)
      _cwc_tok="${_cwc_val#\'}"
      _cwc_tok="${_cwc_tok%%\'*}"
      ;;
    *)
      _cwc_tok="${_cwc_val%% *}"
      _cwc_tok="${_cwc_tok%%"$_cwc_tab"*}"
      ;;
  esac
  case "$_cwc_tok" in
    kache|kache.exe|*/kache|*/kache.exe|\
    kache/shims|kache/shims/*|kache/shims-*|*/kache/shims|*/kache/shims/*|*/kache/shims-*|\
    /usr/lib/kache|/usr/lib/kache/*)
      printf 'kache\n'
      ;;
    sccache|sccache.exe|*/sccache|*/sccache.exe)
      printf 'sccache\n'
      ;;
  esac
}

check_wrapper_env_var() {
  _cwe_name="$1"
  _cwe_val="$2"
  _cwe_kind="$(classify_wrapper_command "$_cwe_val")"
  case "$_cwe_kind" in
    kache)
      CONFLICT_KACHE="1"
      ACTIVE_CONFLICT_ENV_VARS="$(append_space_item "$ACTIVE_CONFLICT_ENV_VARS" "$_cwe_name")"
      ;;
    sccache)
      CONFLICT_SCCACHE="1"
      ACTIVE_CONFLICT_ENV_VARS="$(append_space_item "$ACTIVE_CONFLICT_ENV_VARS" "$_cwe_name")"
      ;;
  esac
}
check_wrapper_env_var "RUSTC_WRAPPER" "${RUSTC_WRAPPER:-}"
check_wrapper_env_var "RUSTC_WORKSPACE_WRAPPER" "${RUSTC_WORKSPACE_WRAPPER:-}"
check_wrapper_env_var "CARGO_BUILD_RUSTC_WRAPPER" "${CARGO_BUILD_RUSTC_WRAPPER:-}"
check_wrapper_env_var "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER" "${CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER:-}"

env | LC_ALL=C awk -F= "$AWK_WRAPPER_HELPERS"'
  $1 ~ /^CARGO_TARGET_.*_RUNNER$/ {
    v = substr($0, length($1) + 2)
    kind = classify_wrapper_token(first_cmd_token(v))
    if (kind != "") print $1 " " kind
  }
' | LC_ALL=C sort > "$TMP_DIR/runner_vars"
while IFS=' ' read -r _rv _rk; do
  [ -n "$_rv" ] || continue
  case "$_rv" in
    *[!A-Za-z0-9_]*) continue ;;
  esac
  case "$_rk" in
    kache) CONFLICT_KACHE="1" ;;
    sccache) CONFLICT_SCCACHE="1" ;;
  esac
  ACTIVE_CONFLICT_ENV_VARS="$(append_space_item "$ACTIVE_CONFLICT_ENV_VARS" "$_rv")"
done < "$TMP_DIR/runner_vars"

if [ "$HAS_DISK_CONFLICTS" = "1" ]; then
  _do_disable="0"
  if [ "$DISABLE_OTHER_WRAPPERS" = "1" ]; then
    _do_disable="1"
  elif [ "$DISABLE_OTHER_WRAPPERS" = "0" ]; then
    _do_disable="0"
  else
    if [ -z "${CI:-}" ] && ( : </dev/tty >/dev/tty ) 2>/dev/null; then
      printf '\n  %s!%s Competing wrapper(s) detected: %s\n' "$C_YELLOW" "$C_RESET" "$CONFLICT_SUMMARY" >/dev/tty
      printf '    Disable them cleanly now (backups saved as *.shardc.bak)? [Y/n] ' >/dev/tty
      if IFS= read -r _ans </dev/tty; then
        case "$_ans" in
          ""|y|Y|yes|YES) _do_disable="1" ;;
          *) _do_disable="0" ;;
        esac
      else
        _do_disable="0"
      fi
    else
      _do_disable="0"
    fi
  fi

  if [ "$_do_disable" = "1" ]; then
    if [ -n "$CONFLICT_CARGO_CFG" ]; then
      if disable_cargo_config_wrappers "$CONFLICT_CARGO_CFG"; then
        DISABLED_SUMMARY="$(append_comma_item "$DISABLED_SUMMARY" "$(pretty_path "$CONFLICT_CARGO_CFG")")"
      else
        KEPT_SUMMARY="$(append_comma_item "$KEPT_SUMMARY" "$(pretty_path "$CONFLICT_CARGO_CFG")")"
      fi
    fi

    while IFS= read -r _rc_hit; do
      [ -n "$_rc_hit" ] || continue
      if disable_shell_rc_wrappers "$_rc_hit"; then
        DISABLED_SUMMARY="$(append_comma_item "$DISABLED_SUMMARY" "$(pretty_path "$_rc_hit")")"
      else
        KEPT_SUMMARY="$(append_comma_item "$KEPT_SUMMARY" "$(pretty_path "$_rc_hit")")"
      fi
    done < "$TMP_DIR/conflict_rcs"

    while IFS= read -r _shim_hit; do
      [ -n "$_shim_hit" ] || continue
      _shim_parent="$(dirname "$_shim_hit")"
      if [ ! -w "$_shim_parent" ]; then
        printf 'warning: %s is not writable; skipping rename of %s\n' "$_shim_parent" "$_shim_hit" >&2
        KEPT_SUMMARY="$(append_comma_item "$KEPT_SUMMARY" "$(pretty_path "$_shim_hit")")"
        continue
      fi
      _shim_target="${_shim_hit}.disabled-by-shardc"
      if [ -e "$_shim_target" ] || [ -L "$_shim_target" ]; then
        _shim_target="${_shim_hit}.disabled-by-shardc.$(date +%Y%m%d%H%M%S)"
        if [ -e "$_shim_target" ] || [ -L "$_shim_target" ]; then
          _shim_target="${_shim_target}.$$"
        fi
      fi
      if mv -- "$_shim_hit" "$_shim_target" 2>/dev/null; then
        DISABLED_SUMMARY="$(append_comma_item "$DISABLED_SUMMARY" "$(pretty_path "$_shim_hit")")"
      else
        printf 'warning: could not move %s to %s\n' "$_shim_hit" "$_shim_target" >&2
        KEPT_SUMMARY="$(append_comma_item "$KEPT_SUMMARY" "$(pretty_path "$_shim_hit")")"
      fi
    done < "$TMP_DIR/conflict_shims"

    # Best-effort stop background services
    if [ "$CONFLICT_KACHE" = "1" ] && command -v kache >/dev/null 2>&1; then
      kache daemon uninstall >/dev/null 2>&1 || true
      if command -v timeout >/dev/null 2>&1; then
        timeout 5 kache daemon stop >/dev/null 2>&1 || true
      elif command -v gtimeout >/dev/null 2>&1; then
        gtimeout 5 kache daemon stop >/dev/null 2>&1 || true
      else
        kache daemon stop >/dev/null 2>&1 || true
      fi
    fi
    if [ "$CONFLICT_SCCACHE" = "1" ] && command -v sccache >/dev/null 2>&1; then
      sccache --stop-server >/dev/null 2>&1 || true
    fi
  else
    KEPT_SUMMARY="$CONFLICT_SUMMARY"
  fi
fi

# Step 4: Shell rc PATH updates (runs after wrapper disabling so .shardc.bak is pristine)
if [ "$SHIM_INSTALLED" = "1" ]; then
  if [ "$MODIFY_PATH" = "1" ] && [ -n "${HOME:-}" ]; then
    _path_unsafe=0
    case "$SHIM_DIR" in
      *\"*|*\`*|*\$*|*\\*|*:*) _path_unsafe=1 ;;
    esac
    case "$INSTALL_DIR" in
      *\"*|*\`*|*\$*|*\\*|*:*) _path_unsafe=1 ;;
    esac

    if [ "$_path_unsafe" = "1" ]; then
      printf 'warning: skipping shell rc PATH update due to unsafe characters in install or shim directory path\n' >&2
    else
      if [ "$SHIM_DIR" != "$INSTALL_DIR" ]; then
        PATH_LINE='export PATH="'"${SHIM_DIR}:${INSTALL_DIR}"':$PATH" # shardc'
      else
        PATH_LINE='export PATH="'"${INSTALL_DIR}"':$PATH" # shardc'
      fi

      record_updated_rc() {
        _ru_disp="$(pretty_path "$1")"
        if [ -n "$UPDATED_RC_FILES" ]; then
          UPDATED_RC_FILES="${UPDATED_RC_FILES}, ${_ru_disp}"
        else
          UPDATED_RC_FILES="${_ru_disp}"
        fi
      }

      append_path_if_missing() {
        _rc_file="$1"
        if [ -f "$_rc_file" ] && grep -Fq '# shardc' "$_rc_file" 2>/dev/null; then
          return 0
        fi
        if [ -e "$_rc_file" ] && [ ! -w "$_rc_file" ]; then
          printf 'warning: %s is read-only; add the following line manually:\n  %s\n' "$_rc_file" "$PATH_LINE" >&2
          return 0
        fi
        if (printf '\n%s\n' "$PATH_LINE" >> "$_rc_file") 2>/dev/null; then
          record_updated_rc "$_rc_file"
        else
          printf 'warning: could not update %s; add the following line manually:\n  %s\n' "$_rc_file" "$PATH_LINE" >&2
        fi
      }

      install_fish_conf_if_missing() {
        _fish_dir="$1"
        _fish_conf_dir="${_fish_dir}/conf.d"
        _fish_file="${_fish_conf_dir}/zz-shardc.fish"
        _fish_legacy="${_fish_conf_dir}/shardc.fish"
        if ! { [ -f "$_fish_file" ] && grep -Fq '# shardc' "$_fish_file" 2>/dev/null; }; then
          if [ -e "$_fish_file" ] && [ ! -w "$_fish_file" ]; then
            printf 'warning: %s is read-only; add shardc to your Fish PATH manually\n' "$_fish_file" >&2
          elif ! mkdir -p -- "$_fish_conf_dir" 2>/dev/null; then
            printf 'warning: could not create %s; add shardc to your Fish PATH manually\n' "$_fish_conf_dir" >&2
          else
            if [ "$SHIM_DIR" != "$INSTALL_DIR" ]; then
              _fish_args="\"${SHIM_DIR}\" \"${INSTALL_DIR}\""
            else
              _fish_args="\"${INSTALL_DIR}\""
            fi
            if (printf '# shardc\nif type -q fish_add_path\n    fish_add_path --prepend --path %s\nelse\n    set -gx PATH %s $PATH\nend\n' "$_fish_args" "$_fish_args" > "$_fish_file") 2>/dev/null; then
              record_updated_rc "$_fish_file"
            else
              printf 'warning: could not update %s; add shardc to your Fish PATH manually\n' "$_fish_file" >&2
            fi
          fi
        fi
        if [ -f "$_fish_file" ] && grep -Fq '# shardc' "$_fish_file" 2>/dev/null; then
          if [ -f "$_fish_legacy" ] && grep -Fq '# shardc' "$_fish_legacy" 2>/dev/null; then
            rm -f -- "$_fish_legacy" 2>/dev/null || true
          fi
        fi
      }

      FISH_CONFIG_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/fish"
      if [ "$SHELL_NAME" = "fish" ] || [ -d "$FISH_CONFIG_DIR" ]; then
        install_fish_conf_if_missing "$FISH_CONFIG_DIR"
      fi
      _zshrc_file="${ZDOTDIR:-$HOME}/.zshrc"
      if [ -f "$_zshrc_file" ] || [ "$SHELL_NAME" = "zsh" ]; then
        append_path_if_missing "$_zshrc_file"
      fi
      if [ -f "$HOME/.bashrc" ] || [ "$SHELL_NAME" = "bash" ]; then
        append_path_if_missing "$HOME/.bashrc"
      fi
      if [ -f "$HOME/.profile" ] || [ "$OS" = "Linux" ]; then
        append_path_if_missing "$HOME/.profile"
      fi
    fi
  else
    case ":${PATH:-}:" in
      *":$SHIM_DIR:"*) ;;
      *)
        if [ "$SHIM_DIR" != "$INSTALL_DIR" ]; then
          MANUAL_PATH_HINT="export PATH=\"${SHIM_DIR}:${INSTALL_DIR}:\$PATH\""
        else
          MANUAL_PATH_HINT="export PATH=\"${INSTALL_DIR}:\$PATH\""
        fi
        ;;
    esac
  fi
else
  case ":${PATH:-}:" in
    *":$INSTALL_DIR:"*) ;;
    *)
      MANUAL_PATH_HINT="export PATH=\"${INSTALL_DIR}:\$PATH\""
      ;;
  esac
fi

# Detect whether PATH already includes installed locations and whether user is already logged in
PATH_ACTIVE="1"
case ":${PATH:-}:" in
  *":$INSTALL_DIR:"*) ;;
  *) PATH_ACTIVE="0" ;;
esac
if [ "$SHIM_INSTALLED" = "1" ]; then
  case ":${PATH:-}:" in
    *":$SHIM_DIR:"*) ;;
    *) PATH_ACTIVE="0" ;;
  esac
  _resolved_cargo="$(command -v cargo 2>/dev/null || true)"
  if [ "$_resolved_cargo" != "$SHIM_DIR/cargo" ]; then
    PATH_ACTIVE="0"
  fi
fi

ALREADY_LOGGED_IN="0"
if [ -n "${HOME:-}" ]; then
  _cfg_base="${XDG_CONFIG_HOME:-$HOME/.config}"
  if [ -f "${_cfg_base}/shardc/token" ]; then
    ALREADY_LOGGED_IN="1"
  elif [ "$OS" = "Darwin" ] && [ -f "$HOME/Library/Application Support/shardc/token" ]; then
    ALREADY_LOGGED_IN="1"
  fi
fi

# Format Option 3 branded summary
DISPLAY_VER="${INSTALLED_VERSION#shardc }"
case "$DISPLAY_VER" in
  v*) ;;
  *) DISPLAY_VER="v${DISPLAY_VER}" ;;
esac

BANNER_ASCII="shardc ${DISPLAY_VER} - Distributed Rust Compilation"
_b_len=${#BANNER_ASCII}
_b_inner=$((_b_len + 4))
if [ "$_b_inner" -lt 55 ]; then _b_inner=55; fi
_b_pad=$((_b_inner - _b_len - 2))

BIN_DISP="$(pretty_path "$INSTALL_DIR/shardc")"
if [ "$WAS_UPGRADE" = "1" ]; then
  BIN_LABEL="Upgraded  "
else
  BIN_LABEL="Binary    "
fi

printf '\n'
printf '%s╭%s╮%s\n' "$C_ORANGE" "$(repeat_str '─' "$_b_inner")" "$C_RESET"
printf '%s│%s  %s%sshardc %s%s %s· Distributed Rust Compilation%s%s%s│%s\n' \
  "$C_ORANGE" "$C_RESET" \
  "$C_BOLD" "$C_ORANGE" "$DISPLAY_VER" "$C_RESET" \
  "$C_DIM" "$C_RESET" \
  "$(repeat_str ' ' "$_b_pad")" \
  "$C_ORANGE" "$C_RESET"
printf '%s╰%s╯%s\n' "$C_ORANGE" "$(repeat_str '─' "$_b_inner")" "$C_RESET"

printf '  %s✓%s Verified    %sSHA-256 (%s)%s\n' "$C_GREEN" "$C_RESET" "$C_DIM" "$TARGET" "$C_RESET"
printf '  %s✓%s %s  %s\n' "$C_GREEN" "$C_RESET" "$BIN_LABEL" "$BIN_DISP"
if [ "$SHIM_INSTALLED" = "1" ]; then
  SHIM_DISP="$(pretty_path "$SHIM_DIR/cargo")"
  if [ "$ALREADY_LOGGED_IN" = "1" ]; then
    printf '  %s✓%s Cargo shim  %s %s(active)%s\n' "$C_GREEN" "$C_RESET" "$SHIM_DISP" "$C_DIM" "$C_RESET"
  else
    printf '  %s✓%s Cargo shim  %s %s(inactive until login)%s\n' "$C_GREEN" "$C_RESET" "$SHIM_DISP" "$C_DIM" "$C_RESET"
  fi
fi
if [ -n "$UPDATED_RC_FILES" ]; then
  printf '  %s✓%s PATH        %s\n' "$C_GREEN" "$C_RESET" "$UPDATED_RC_FILES"
fi
if [ -n "$DISABLED_SUMMARY" ]; then
  printf '  %s✓%s Disabled    %s %s(backups saved as *.shardc.bak)%s\n' "$C_GREEN" "$C_RESET" "$DISABLED_SUMMARY" "$C_DIM" "$C_RESET"
fi
if [ -n "$KEPT_SUMMARY" ]; then
  printf '  %s!%s Conflicts   %s\n' "$C_YELLOW" "$C_RESET" "$KEPT_SUMMARY"
fi
if [ -n "$ACTIVE_CONFLICT_ENV_VARS" ]; then
  printf '  %s!%s Active env  %s\n' "$C_YELLOW" "$C_RESET" "$ACTIVE_CONFLICT_ENV_VARS"
fi

if [ -n "$KEPT_SUMMARY" ]; then
  printf '\n%sDisable competing wrappers cleanly:%s\n' "$C_BOLD" "$C_RESET"
  printf '  %s$%s %scurl -fsSL https://shardc.dev/install.sh | sh -s -- --disable-other-wrappers%s\n' "$C_ORANGE" "$C_RESET" "$C_CYAN" "$C_RESET"
fi

if [ -n "$MANUAL_PATH_HINT" ]; then
  printf '\n%sAdd shardc to your PATH:%s\n' "$C_BOLD" "$C_RESET"
  printf '  %s$%s %s\n' "$C_ORANGE" "$C_RESET" "$MANUAL_PATH_HINT"
fi

printf '\n%sGet started:%s\n' "$C_BOLD" "$C_RESET"
if [ -n "$ACTIVE_CONFLICT_ENV_VARS" ]; then
  if [ "${SHELL_NAME:-}" = "fish" ]; then
    printf '  %s$%s %sset -e %s%s       %s# clear competing wrapper env%s\n' "$C_ORANGE" "$C_RESET" "$C_CYAN" "$ACTIVE_CONFLICT_ENV_VARS" "$C_RESET" "$C_DIM" "$C_RESET"
  else
    printf '  %s$%s %sunset %s%s        %s# clear competing wrapper env%s\n' "$C_ORANGE" "$C_RESET" "$C_CYAN" "$ACTIVE_CONFLICT_ENV_VARS" "$C_RESET" "$C_DIM" "$C_RESET"
  fi
fi
if [ -n "$ACTIVE_CONFLICT_ENV_VARS" ] || { [ "$PATH_ACTIVE" != "1" ] && [ -z "$MANUAL_PATH_HINT" ]; }; then
  printf '  %s$%s %sexec $SHELL%s              %s# reload PATH%s\n' "$C_ORANGE" "$C_RESET" "$C_CYAN" "$C_RESET" "$C_DIM" "$C_RESET"
fi
if [ "$ALREADY_LOGGED_IN" != "1" ]; then
  printf '  %s$%s %sshardc login%s             %s# sign in & link this machine%s\n' "$C_ORANGE" "$C_RESET" "$C_CYAN" "$C_RESET" "$C_DIM" "$C_RESET"
fi
if [ "$SHIM_INSTALLED" = "1" ]; then
  printf '  %s$%s %scargo build --release%s    %s# offloads to cloud CPUs automatically%s\n' "$C_ORANGE" "$C_RESET" "$C_CYAN" "$C_RESET" "$C_DIM" "$C_RESET"
else
  printf '  %s$%s %sshardc cargo build --release%s  %s# offloads to cloud CPUs%s\n' "$C_ORANGE" "$C_RESET" "$C_CYAN" "$C_RESET" "$C_DIM" "$C_RESET"
fi

printf '\n%sTip: Run `shardc doctor` anytime to check your connection.%s\n' "$C_DIM" "$C_RESET"

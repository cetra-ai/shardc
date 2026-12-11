#!/bin/sh
set -eu

# Installer for prebuilt shardc release binaries.
# Options:
#   --no-shim                Do not install the passive cargo PATH shim or edit shell rc files
# Environment overrides:
#   SHARDC_REPO              GitHub owner/repo (default: cetra-ai/shardc)
#   SHARDC_VERSION           Release tag vX.Y.Z or "latest" (default: latest)
#   SHARDC_DOWNLOAD_BASE_URL Custom base URL (HTTPS, or HTTP for localhost only)
#   SHARDC_INSTALL_DIR       Target bin directory (default: $XDG_BIN_HOME or $HOME/.local/bin)
#   SHARDC_SHIM_DIR          Target cargo shim directory (default: $HOME/.shardc/shims)
#   SHARDC_NO_SHIM           Set to 1/true/yes to skip shim installation and rc edits
#   SHARDC_MODIFY_PATH       Set to 0/false/no to skip shell rc PATH updates (default: 0 in CI, 1 otherwise)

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
while [ "$#" -gt 0 ]; do
  case "$1" in
    --no-shim)
      CLI_NO_SHIM="1"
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

printf 'Downloading %s (%s)...\n' "$ARCHIVE" "$VERSION"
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

mv -f -- "$TMP_INSTALL_FILE" "$INSTALL_DIR/shardc"
TMP_INSTALL_FILE=""

printf 'Installed %s to %s/shardc\n' "$INSTALLED_VERSION" "$INSTALL_DIR"

if [ "$NO_SHIM" != "1" ] && [ -n "$SHIM_DIR" ]; then
  mkdir -p -- "$SHIM_DIR"
  SHIM_DIR="$(CDPATH= cd -- "$SHIM_DIR" && pwd)"
  TMP_SHIM_LINK="$SHIM_DIR/.cargo.tmp.$$"
  rm -f -- "$TMP_SHIM_LINK"
  ln -s -- "$INSTALL_DIR/shardc" "$TMP_SHIM_LINK"
  mv -f -- "$TMP_SHIM_LINK" "$SHIM_DIR/cargo"
  TMP_SHIM_LINK=""
  printf 'Installed passive cargo shim to %s/cargo (inactive until '\''shardc login'\'')\n' "$SHIM_DIR"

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

      UPDATED_RC_FILES=""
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
          if [ -n "$UPDATED_RC_FILES" ]; then
            UPDATED_RC_FILES="${UPDATED_RC_FILES}, ${_rc_file}"
          else
            UPDATED_RC_FILES="${_rc_file}"
          fi
        else
          printf 'warning: could not update %s; add the following line manually:\n  %s\n' "$_rc_file" "$PATH_LINE" >&2
        fi
      }

      SHELL_NAME="${SHELL:-}"
      SHELL_NAME="${SHELL_NAME##*/}"
      if [ -f "$HOME/.zshrc" ] || [ "$SHELL_NAME" = "zsh" ]; then
        append_path_if_missing "$HOME/.zshrc"
      fi
      if [ -f "$HOME/.bashrc" ] || [ "$SHELL_NAME" = "bash" ]; then
        append_path_if_missing "$HOME/.bashrc"
      fi
      if [ -f "$HOME/.profile" ] || [ "$OS" = "Linux" ]; then
        append_path_if_missing "$HOME/.profile"
      fi

      if [ -n "$UPDATED_RC_FILES" ]; then
        printf 'Updated PATH in: %s\n' "$UPDATED_RC_FILES"
        printf 'Restart your shell (or run `exec $SHELL`) and run '\''shardc login'\'' to activate.\n'
      fi
    fi
  else
    case ":${PATH:-}:" in
      *":$SHIM_DIR:"*) ;;
      *)
        if [ "$SHIM_DIR" != "$INSTALL_DIR" ]; then
          printf 'To add shardc and the cargo shim to your PATH, run:\n  export PATH="%s:%s:$PATH"\n' "$SHIM_DIR" "$INSTALL_DIR"
        else
          printf 'To add shardc to your PATH, run:\n  export PATH="%s:$PATH"\n' "$INSTALL_DIR"
        fi
        ;;
    esac
  fi
else
  case ":${PATH:-}:" in
    *":$INSTALL_DIR:"*) ;;
    *)
      printf 'To add shardc to your PATH, run:\n  export PATH="%s:$PATH"\n' "$INSTALL_DIR"
      ;;
  esac
fi

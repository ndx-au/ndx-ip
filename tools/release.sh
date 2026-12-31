#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Reproducible 7-target static release builder and verifier for ndx-ip.
# Strictly POSIX sh compatible; never mutates the repository tree or creates git tags.

set -eu

ALL_TARGETS="linux/amd64 linux/arm64 openbsd/amd64 openbsd/arm64 freebsd/amd64 freebsd/arm64 darwin/arm64"
BINARIES="ndx-setup ndxctl ndx-ipd ndx-relay ndx-netd"
VERSION_PKG="github.com/ndx-au/ndx-ip/internal/version.Version"

usage() {
	cat >&2 <<'EOF'
Usage:
  tools/release.sh --version VERSION --out-dir DIR [--targets LIST] [--verify]
  tools/release.sh --version VERSION --out-dir DIR --verify-only
  tools/release.sh --check-static-elf FILE

Options:
  --version VERSION     Release version string stamped via -ldflags -X (e.g. v0.1.0-rc.1)
  --out-dir DIR         Output directory for deterministic .tar.gz archives and SHA256SUMS
  --targets LIST        Comma-separated subset of supported targets (default: all 7 targets)
  --verify              Verify SHA256SUMS, linux/amd64 static ELF (readelf -d), and --version after building
  --verify-only         Verify an existing --out-dir without rebuilding
  --check-static-elf F  Verify that ELF binary F has zero NEEDED dynamic entries and exit
EOF
	exit 2
}

is_allowed_target() {
	for allowed_t in $ALL_TARGETS; do
		if [ "$allowed_t" = "$1" ]; then
			return 0
		fi
	done
	return 1
}

check_static_elf() {
	elf_bin="$1"
	if [ ! -f "$elf_bin" ]; then
		echo "error: binary not found: $elf_bin" >&2
		return 1
	fi
	if ! command -v readelf >/dev/null 2>&1; then
		echo "error: readelf is required for static ELF verification" >&2
		return 1
	fi
	dyn_out="$(readelf -d "$elf_bin" 2>&1)" || {
		echo "error: readelf failed on $elf_bin: $dyn_out" >&2
		return 1
	}
	if printf '%s\n' "$dyn_out" | grep -q '(NEEDED)'; then
		echo "error: dynamic NEEDED library detected in $elf_bin:" >&2
		printf '%s\n' "$dyn_out" | grep '(NEEDED)' >&2
		return 1
	fi
	return 0
}

check_version_output() {
	ver_bin="$1"
	ver_name="$2"
	ver_expected="$3"
	ver_got="$("$ver_bin" --version 2>&1)" || {
		echo "error: $ver_name --version failed: $ver_got" >&2
		return 1
	}
	ver_want="${ver_name} ${ver_expected}"
	if [ "$ver_got" != "$ver_want" ]; then
		echo "error: version mismatch for $ver_name: got '$ver_got', want '$ver_want'" >&2
		return 1
	fi
	return 0
}

verify_out_dir() {
	out_dir="$1"
	version="$2"
	if [ ! -f "${out_dir}/SHA256SUMS" ]; then
		echo "error: missing ${out_dir}/SHA256SUMS" >&2
		return 1
	fi
	(
		cd "$out_dir"
		sha256sum -c SHA256SUMS
	)

	linux_archive="${out_dir}/ndx-ip_${version}_linux_amd64.tar.gz"
	if [ -f "$linux_archive" ]; then
		verify_tmp="$(mktemp -d "${TMPDIR:-/tmp}/ndx-verify.XXXXXX")"
		trap 'rm -rf "$verify_tmp"' EXIT INT TERM
		tar -xzf "$linux_archive" -C "$verify_tmp"
		extract_dir="${verify_tmp}/ndx-ip_${version}_linux_amd64"
		for bin in $BINARIES; do
			bin_path="${extract_dir}/${bin}"
			check_static_elf "$bin_path"
			check_version_output "$bin_path" "$bin" "$version"
			echo "verified ${bin}: static ELF + version ${version}"
		done
		rm -rf "$verify_tmp"
		trap - EXIT INT TERM
	fi
}

VERSION=""
OUT_DIR=""
TARGETS=""
DO_VERIFY=0
VERIFY_ONLY=0
CHECK_ELF=""

while [ $# -gt 0 ]; do
	case "$1" in
		--version)
			[ $# -ge 2 ] || usage
			VERSION="$2"
			shift 2
			;;
		--out-dir)
			[ $# -ge 2 ] || usage
			OUT_DIR="$2"
			shift 2
			;;
		--targets)
			[ $# -ge 2 ] || usage
			TARGETS="$2"
			shift 2
			;;
		--verify)
			DO_VERIFY=1
			shift
			;;
		--verify-only)
			VERIFY_ONLY=1
			shift
			;;
		--check-static-elf)
			[ $# -ge 2 ] || usage
			CHECK_ELF="$2"
			shift 2
			;;
		-h|--help)
			usage
			;;
		*)
			echo "error: unknown argument: $1" >&2
			usage
			;;
	esac
done

if [ -n "$CHECK_ELF" ]; then
	check_static_elf "$CHECK_ELF"
	exit 0
fi

if [ -z "$VERSION" ] || [ -z "$OUT_DIR" ]; then
	usage
fi

case "$VERSION" in
	*[!A-Za-z0-9._+-]*|"")
		echo "error: invalid version string: $VERSION" >&2
		exit 2
		;;
esac

if [ "$VERIFY_ONLY" -eq 1 ]; then
	verify_out_dir "$OUT_DIR" "$VERSION"
	exit 0
fi

REPO_ROOT="$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)"

if [ -z "${SOURCE_DATE_EPOCH:-}" ]; then
	if git -C "$REPO_ROOT" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
		SOURCE_DATE_EPOCH="$(git -C "$REPO_ROOT" log -1 --format=%ct)"
	else
		SOURCE_DATE_EPOCH="0"
	fi
fi
export SOURCE_DATE_EPOCH
export TZ="UTC"
export LC_ALL="C"

if [ -z "$TARGETS" ]; then
	TARGET_LIST="$ALL_TARGETS"
else
	TARGET_LIST=""
	OLD_IFS="$IFS"
	IFS=','
	for t in $TARGETS; do
		IFS="$OLD_IFS"
		if ! is_allowed_target "$t"; then
			echo "error: unsupported target: $t" >&2
			exit 2
		fi
		TARGET_LIST="${TARGET_LIST} ${t}"
		IFS=','
	done
	IFS="$OLD_IFS"
fi

mkdir -p "$OUT_DIR"
OUT_ABS="$(CDPATH='' cd -- "$OUT_DIR" && pwd)"

STAGE_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/ndx-release.XXXXXX")"
trap 'rm -rf "$STAGE_ROOT"' EXIT INT TERM

LDFLAGS="-s -w -buildid= -X ${VERSION_PKG}=${VERSION}"

for target in $TARGET_LIST; do
	goos="${target%/*}"
	goarch="${target#*/}"
	pkg_name="ndx-ip_${VERSION}_${goos}_${goarch}"
	stage_dir="${STAGE_ROOT}/${pkg_name}"
	mkdir -p "$stage_dir"

	for bin in $BINARIES; do
		(
			cd "$REPO_ROOT"
			CGO_ENABLED=0 GOOS="$goos" GOARCH="$goarch" \
				go build -trimpath -buildvcs=false -ldflags "$LDFLAGS" \
				-o "${stage_dir}/${bin}" "./cmd/${bin}"
		)
		chmod 0755 "${stage_dir}/${bin}"
	done

	for doc in LICENSE README.md; do
		if [ -f "${REPO_ROOT}/${doc}" ]; then
			cp "${REPO_ROOT}/${doc}" "${stage_dir}/${doc}"
			chmod 0644 "${stage_dir}/${doc}"
		fi
	done
	for license in "$REPO_ROOT"/setup/web/assets/fonts/*-OFL.txt; do
		cp "$license" "$stage_dir/"
		chmod 0644 "$stage_dir/${license##*/}"
	done
	chmod 0755 "$stage_dir"

	archive="${OUT_ABS}/${pkg_name}.tar.gz"
	tar --sort=name \
		--mtime="@${SOURCE_DATE_EPOCH}" \
		--owner=0 --group=0 --numeric-owner \
		-C "$STAGE_ROOT" -cf - "$pkg_name" \
		| gzip -n -9 > "$archive"
done

(
	cd "$OUT_ABS"
	rm -f SHA256SUMS
	# Deterministic sorted order across archives only.
	set -- ndx-ip_*.tar.gz
	if [ ! -e "$1" ]; then
		echo "error: no archives produced" >&2
		exit 1
	fi
	LC_ALL=C printf '%s\n' "$@" | sort | xargs sha256sum > SHA256SUMS
)

rm -rf "$STAGE_ROOT"
trap - EXIT INT TERM

if [ "$DO_VERIFY" -eq 1 ]; then
	verify_out_dir "$OUT_ABS" "$VERSION"
fi

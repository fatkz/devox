#!/bin/sh
# ======================================================================
# devox installer — installs the `devox` command (interactive chat + CLI).
#
# One command, from a clone of this repo:   ./install.sh
# It auto-installs Bun (with curl+unzip) and, on Linux, bubblewrap, runs
# `bun install`, and puts `devox` on your PATH (~/.local/bin).
#
# Fully local on BOTH macOS (seatbelt worker) and Linux (bwrap worker) —
# no VM. Supported: macOS and glibc/musl Linux on x86_64/arm64. Verified
# end-to-end on macOS arm64, Linux arm64, and native x86_64 (CI).
#
# SAFETY: never touches a global OMP install (~/.omp). The underlying
# `harness/devox` launcher sandboxes HOME to <project>/.state/harness/home.
# ======================================================================
set -eu

PROJECT_ROOT=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
BINDIR=${DEVOX_BINDIR:-$HOME/.local/bin}
CMD=${DEVOX_NAME:-devox}
WRAPPER="$BINDIR/$CMD"

say() { printf '%s\n' "$*"; }
die() { printf 'install.sh: %s\n' "$*" >&2; exit 1; }

# --- preflight ---
[ -f "$PROJECT_ROOT/harness/devox" ] || die "harness/devox launcher not found at $PROJECT_ROOT"
[ -f "$PROJECT_ROOT/harness/src/cli.ts" ] || die "harness/src/cli.ts missing"
[ -f "$PROJECT_ROOT/harness/configs/interactive-linux.json" ] || die "interactive-linux.json missing"
[ -f "$PROJECT_ROOT/harness/configs/interactive-macos.json" ] || die "interactive-macos.json missing"

OS=$(uname -s)
ARCH=$(uname -m)
case "$OS" in
	Linux|Darwin) ;;
	*) die "unsupported OS: $OS — only Linux and macOS have a worker-sandbox backend (Windows is not supported)" ;;
esac
case "$ARCH" in
	x86_64|amd64|arm64|aarch64) ;;
	*) die "unsupported CPU: $ARCH — the worker seccomp policy supports only x86_64/amd64 and arm64/aarch64" ;;
esac

# --- privilege helper for system package installs ---
if [ "$(id -u)" -eq 0 ]; then SUDO=; elif command -v sudo >/dev/null 2>&1; then SUDO=sudo; else SUDO=; fi
pkg_install() { # $@ = package names; returns non-zero if no known manager
	if command -v apt-get >/dev/null 2>&1; then $SUDO apt-get update -qq && $SUDO apt-get install -y "$@"
	elif command -v dnf    >/dev/null 2>&1; then $SUDO dnf install -y "$@"
	elif command -v yum    >/dev/null 2>&1; then $SUDO yum install -y "$@"
	elif command -v pacman >/dev/null 2>&1; then $SUDO pacman -Sy --noconfirm "$@"
	elif command -v zypper >/dev/null 2>&1; then $SUDO zypper --non-interactive install "$@"
	elif command -v apk    >/dev/null 2>&1; then $SUDO apk add "$@"
	else return 1; fi
}

# --- Bun (auto-install unless DEVOX_NO_AUTOINSTALL=1) ---
if [ ! -x "$HOME/.bun/bin/bun" ] && ! command -v bun >/dev/null 2>&1; then
	if [ "${DEVOX_NO_AUTOINSTALL:-0}" = "1" ]; then
		die "Bun not found. Install it: curl -fsSL https://bun.sh/install | bash"
	fi
	say "[*] Bun not found -> installing (curl https://bun.sh/install)..."
	# Bun's installer needs curl + unzip; install whichever is missing.
	need=""
	command -v curl  >/dev/null 2>&1 || need="$need curl"
	command -v unzip >/dev/null 2>&1 || need="$need unzip"
	[ -z "$need" ] || pkg_install $need || die "need$need to install Bun — install them, then re-run"
	curl -fsSL https://bun.sh/install | bash || die "Bun install failed; install manually: curl -fsSL https://bun.sh/install | bash"
fi
BUN="$HOME/.bun/bin/bun"; [ -x "$BUN" ] || BUN=$(command -v bun)

# --- worker sandbox backend (per OS) ---
if [ "$OS" = "Linux" ]; then
	# bwrap (bubblewrap) is mandatory for the Linux worker; getent locates $HOME for the launcher.
	if [ ! -x /usr/bin/bwrap ] && ! command -v bwrap >/dev/null 2>&1; then
		say "[*] bubblewrap (bwrap) not found -> installing..."
		pkg_install bubblewrap || say "[!] could not auto-install bubblewrap; install it manually (e.g. apt install bubblewrap)"
	fi
	if [ ! -x /usr/bin/getent ] && ! command -v getent >/dev/null 2>&1; then
		# Debian/Ubuntu: libc-bin; Alpine/musl: musl-utils provides getent.
		pkg_install libc-bin 2>/dev/null || pkg_install musl-utils 2>/dev/null || \
			say "[!] getent not found; if the launcher cannot locate HOME, pass --bun <path> or install getent"
	fi
	[ -x /usr/bin/bwrap ] || command -v bwrap >/dev/null 2>&1 || \
		say "[!] WARNING: bwrap still missing — the Linux worker will not start until it is installed"
else
	# macOS: sandbox-exec ships with the OS; just verify.
	[ -x /usr/bin/sandbox-exec ] || die "/usr/bin/sandbox-exec missing — required for the macOS worker sandbox"
fi

# --- dependencies ---
if [ ! -d "$PROJECT_ROOT/harness/node_modules" ]; then
	say "[*] harness/node_modules missing -> running 'bun install' (frozen lockfile)..."
	( cd "$PROJECT_ROOT/harness" && "$BUN" install --frozen-lockfile ) \
		|| die "bun install failed; install dependencies manually in harness/"
else
	say "[*] harness/node_modules present -> skipping install"
fi

# --- LFS data: RAG knowledge DB + reviewed bundle (what the harness uses) ---
DB="$PROJECT_ROOT/harness/knowledge-stage2/vuln_knowledge_base_stage2.db"
BUNDLE_TGZ="$PROJECT_ROOT/harness/data/h1-reviewed-bundle.tar.gz"
BUNDLE_DIR="$PROJECT_ROOT/harness/reference-bundles/h1bundle_be1f25404bb56670404a5eb5968ce6d498940e551b4a9f448efa0f76ca6ce036"
if [ -d "$PROJECT_ROOT/.git" ]; then
	if ! command -v git-lfs >/dev/null 2>&1; then
		say "[*] git-lfs not found -> installing (needed for the knowledge DB)..."
		pkg_install git-lfs 2>/dev/null || say "[!] install git-lfs to fetch the knowledge DB"
	fi
	if command -v git-lfs >/dev/null 2>&1; then
		( cd "$PROJECT_ROOT" && git lfs install --local >/dev/null 2>&1; git lfs pull ) \
			|| say "[!] 'git lfs pull' failed; the knowledge DB may remain a pointer"
	fi
fi
# A real DB starts with the SQLite magic; a pointer file does not.
if [ -f "$DB" ] && ! head -c 15 "$DB" | grep -q "SQLite format 3"; then
	say "[!] knowledge DB is still an LFS pointer — run 'git lfs pull' (install git-lfs first)"
fi
# Extract the reviewed bundle once (40M tgz -> 264M tree) so the default config resolves it.
if [ -f "$BUNDLE_TGZ" ] && [ ! -d "$BUNDLE_DIR" ]; then
	mkdir -p "$PROJECT_ROOT/harness/reference-bundles"
	tar xzf "$BUNDLE_TGZ" -C "$PROJECT_ROOT/harness/reference-bundles" \
		&& say "[*] extracted reviewed reference bundle" \
		|| say "[!] reviewed bundle extraction failed"
fi

# --- write the launcher command (quoted heredoc: nothing expands here) ---
mkdir -p "$BINDIR"
cat > "$WRAPPER" <<'DEVOX'
#!/bin/sh
# devox — launches the controlled research harness like OMP.
# Generated by install.sh. Does NOT touch the global OMP (~/.omp).
set -u
ROOT="__ROOT__"
OS=$(uname -s)
case "$OS" in
	Linux)  CFG="$ROOT/harness/configs/interactive-linux.json" ;;
	Darwin) CFG="$ROOT/harness/configs/interactive-macos-local.json" ;;
	*) printf 'devox: unsupported OS\n' >&2; exit 1 ;;
esac
BUN="$HOME/.bun/bin/bun"; [ -x "$BUN" ] || BUN=$(command -v bun 2>/dev/null || true)

# ---- friendly doctor: print OK / ERROR instead of raw JSON ----
if [ "${1:-}" = "doctor" ]; then
	shift
	out=$("$ROOT/harness/devox" doctor "$@" 2>&1) || true
	if [ -n "$BUN" ]; then
		printf '%s' "$out" | "$BUN" -e '
const t = await Bun.stdin.text();
let d; try { d = JSON.parse(t); } catch { console.log(t); process.exit(2); }
const bad = (d.packages || []).filter(p => !p.ok);
if (d.readyForConfiguredRun && bad.length === 0) {
  console.log("OK \u2705  harness environment ready (SDK pins correct, ready to run)");
  process.exit(0);
}
console.log("ERROR \u274c  harness environment not ready:");
if (!d.readyForConfiguredRun) console.log("  - readyForConfiguredRun: false");
for (const p of bad) console.log("  - package " + p.name + ": expected " + p.expected + ", installed " + (p.installed || "none"));
process.exit(1);
'
		exit $?
	fi
	printf '%s\n' "$out"
	exit 0
fi

# ---- no args: launch the OMP-like local interactive chat (Linux bwrap / macOS seatbelt) ----
if [ "$#" -eq 0 ]; then
	exec "$ROOT/harness/devox" chat --config "$CFG"
fi

# ---- chat/workbench subcommands: inject OS config when not supplied ----
case "$1" in
	chat|chat-login|chat-auth-status|chat-auth-refresh|chat-logout|chat-grant-status|workbench-doctor)
		has_cfg=0
		for a in "$@"; do [ "$a" = "--config" ] && has_cfg=1; done
		if [ "$has_cfg" -eq 0 ]; then
			sub="$1"; shift
			exec "$ROOT/harness/devox" "$sub" --config "$CFG" "$@"
		fi
		;;
esac

# ---- everything else passes through (lab, knowledge, run, report, ...) ----
exec "$ROOT/harness/devox" "$@"
DEVOX
sed "s|__ROOT__|$PROJECT_ROOT|" "$WRAPPER" > "$WRAPPER.tmp" && mv "$WRAPPER.tmp" "$WRAPPER"
chmod 0755 "$WRAPPER"
say "[*] installed: $WRAPPER"

# --- ensure BINDIR on PATH ---
case ":$PATH:" in
	*":$BINDIR:"*) PATH_OK=1 ;;
	*) PATH_OK=0 ;;
esac
if [ "$PATH_OK" -eq 0 ]; then
	RC="$HOME/.zshrc"
	case "${SHELL:-}" in *bash) RC="$HOME/.bashrc" ;; esac
	MARK="# devox PATH (added by install.sh)"
	if [ ! -f "$RC" ] || ! grep -qF "$MARK" "$RC" 2>/dev/null; then
		{
			printf '\n%s\n' "$MARK"
			printf 'export PATH="%s:$PATH"\n' "$BINDIR"
		} >> "$RC"
		say "[*] added $BINDIR to PATH in $RC"
	fi
	say "[!] open a new terminal, or run: export PATH=\"$BINDIR:\$PATH\""
fi

say ""
say "Done. Try:"
say "  $CMD doctor            # environment check (OK / ERROR)"
say "  $CMD chat-login        # sign in to Claude"
say "  $CMD                   # interactive chat (local, no VM)"
say ""
say "Full command list:       $CMD --help"
say "A global OMP install (~/.omp), if any, is NOT touched."

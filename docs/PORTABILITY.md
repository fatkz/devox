# Portability — supported platforms, easy install, and verification

## One-line install

```sh
./install.sh
```

It auto-installs **Bun** (with its `curl`+`unzip` prerequisites) and, on Linux,
**bubblewrap (`bwrap`)** via the detected package manager (apt/dnf/yum/pacman/
zypper/apk), runs `bun install`, and installs the `devox` command to
`~/.local/bin`. On macOS it verifies the built-in `sandbox-exec`. It never
touches a global OMP install. Set `DEVOX_NO_AUTOINSTALL=1` to skip auto-install.

## Support matrix

| Platform | Arch | Status | Worker backend |
|---|---|---|---|
| macOS | arm64 | ✅ **verified** (dev machine) | `sandbox-exec` (built-in) |
| macOS | x86_64 | 🟡 code-identical, not independently verified (no x86 Mac on hand) | `sandbox-exec` (built-in) |
| Linux glibc (Ubuntu/Debian/Fedora/RHEL/Arch…) | arm64 | ✅ **verified** (Ubuntu 24.04 container) | `bwrap` (auto-installed) |
| Linux glibc | x86_64 | ✅ **verified** (GitHub Actions, native Ubuntu 22.04 + 24.04) | `bwrap` (auto-installed) |
| Linux musl (Alpine) | x64/arm64 | ⚠️ best-effort (libc fallback added; not fully verified) | `bwrap` |
| Windows | any | ❌ not supported | — (no Unix sandbox backend) |
| Other CPU (riscv, ppc64…) | — | ❌ not supported | — (seccomp table is x64/arm64 only) |

> **x86_64 verification:** the dev host is arm64, where a native **linux/arm64**
> container passed end-to-end, but a **linux/amd64** attempt only emulated via qemu
> (Bun crashes with `SIGILL` under qemu — an emulation artifact, not a harness bug).
> To verify x86_64 natively, `.github/workflows/linux-x86-smoke.yml` runs the full
> install + `devox doctor` + typecheck + bwrap worker smoke on **native x86_64
> GitHub runners**. Both **Ubuntu 22.04 and 24.04 pass**, selecting
> `pi-natives-linux-x64` and reporting
> `worker-smoke: platform=linux isolation=linux-bwrap exit=0 ... => OK`.
> Note: Ubuntu 23.10+ restricts unprivileged user namespaces via AppArmor; the CI
> relaxes `kernel.apparmor_restrict_unprivileged_userns` so `bwrap` can start — do
> the same (or run privileged) on a hardened 24.04 host.

Requirements on every platform: **Bun** (pinned, auto-installed) and a
64-bit x86_64/arm64 CPU. Linux additionally needs `bwrap` and `getent`
(both auto-installed by `install.sh`).

## What was verified (not just claimed)

Inside a privileged `ubuntu:24.04` **linux/arm64** container (native on the arm64
host), `install.sh` ran end-to-end and:

1. auto-installed Bun + bubblewrap, then `bun install` selected the correct
   **`@oh-my-pi/pi-natives-linux-<arch>`** native package automatically (the
   platform natives are `optionalDependencies` of `@oh-my-pi/pi-natives`, gated
   by `os`/`cpu`, so each host installs only its match);
2. `devox doctor` returned **OK** (SDK pins correct, ready to run);
3. a `bwrap`-isolated worker executed a sandboxed command with the workspace
   bind-mounted at `/workspace` and returned `LINUX_WORKER_OK` (isolation
   `linux-bwrap`, exit 0, workspace file read back from inside the sandbox).

## Real gaps found and fixed during verification

- **Bun installer needs `unzip`** (missing on minimal Linux) → `install.sh` now
  installs `curl`+`unzip` before Bun.
- **bwrap was not auto-installed** → `install.sh` now installs `bubblewrap`
  cross-distro.
- **`libc.so.6` was hard-coded** (broke musl/Alpine) → `worker-isolation.ts`
  now resolves glibc *or* musl libc (`libc.musl-<arch>.so.1`).

## Notes

- The harness intentionally **rejects symlinked executables** and workspaces
  overlapping protected mounts (`/tmp`, `/proc`, …) as a security control; tools
  must pass real (realpath-resolved) binaries and a non-protected workspace.
- `bwrap` inside Docker needs user-namespace privileges; the verification used a
  `--privileged` container to approximate a bare-metal Linux host. On a real
  Linux host bwrap works unprivileged where user namespaces are enabled.

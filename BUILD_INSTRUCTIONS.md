# Build Instructions — KeyManager v1.1.0

## Prerequisites

### Native Windows x64 Build (recommended)
- Windows 10/11 x64 development host
- Node.js 22.22+ or 24 LTS+ and npm (Vitest 5 / jsdom 31 require Node 22.22+; CI uses Node 24)
- Rust stable toolchain (`rustup`, target `x86_64-pc-windows-msvc`) with
  `rustfmt` and `clippy` components
- Visual Studio Build Tools 2022 with “Desktop development with C++”
- WebView2 Runtime (for running the app)
- NSIS 3.09+ (Tauri downloads the needed tooling automatically on Windows if
  missing)

> Release installers for this repository are built by GitHub Actions on
> `windows-latest` (`.github/workflows/build.yml`). The local development host
> used for v1.1.0 authoring was Windows ARM64 without MSVC/administrator rights,
> so the x64 installer and full Windows test suite are produced in CI.

### Cross-Compiling Windows x64 NSIS Installer on Debian/Ubuntu Linux
- Node.js 22.22+ or 24 LTS+ and npm (Vitest 5 / jsdom 31 require Node 22.22+; CI uses Node 24)
- Rust stable + `rustup target add x86_64-pc-windows-msvc`
- `cargo install --locked cargo-xwin`
- System packages: `nsis`, `clang`, `lld`, `llvm`, `pkg-config`, `build-essential`
- (For running Rust tests natively on Linux): `libwebkit2gtk-4.1-dev`,
  `libgtk-3-dev`, `libayatana-appindicator3-dev`, `librsvg2-dev`

## Build & Test Steps

Run from the repository root unless noted.

1. **Install frontend dependencies from the lockfile**
   ```bash
   npm ci
   ```

2. **Audit dependencies**
   ```bash
   npm audit --audit-level=high
   # Install cargo-audit separately if needed, e.g. prebuilt binary:
   # https://github.com/rustsec/rustsec/releases/tag/cargo-audit%2Fv0.23.0
   cargo audit --file src-tauri/Cargo.lock
   ```

3. **Typecheck and build the React + TypeScript frontend**
   ```bash
   npm run build
   ```

4. **Run frontend tests**
   ```bash
   npm test
   ```

5. **Check Rust formatting, lints, and tests**
   ```bash
   cargo fmt --manifest-path src-tauri/Cargo.toml --all -- --check
   cargo clippy --manifest-path src-tauri/Cargo.toml --all-targets -- -D warnings
   cargo test --manifest-path src-tauri/Cargo.toml --lib
   ```
   `--lib` runs the unit/security suite without linking the desktop binary.
   On a normal Windows x64 setup with MSVC, the plain `cargo test` also works.

6. **Build the Windows x64 binary and NSIS installer**
   - **On Windows (x64 MSVC host)**:
     ```powershell
     npx tauri build --target x86_64-pc-windows-msvc --bundles nsis
     ```
   - **On Linux (cross-compiling via cargo-xwin)**:
     ```bash
     npx tauri build --runner cargo-xwin --target x86_64-pc-windows-msvc --bundles nsis
     ```

7. **Generate the installer checksum**
   Installer path:
   `src-tauri/target/x86_64-pc-windows-msvc/release/bundle/nsis/KeyManager_1.1.0_x64-setup.exe`

   PowerShell:
   ```powershell
   $exe = "src-tauri/target/x86_64-pc-windows-msvc/release/bundle/nsis/KeyManager_1.1.0_x64-setup.exe"
   $hash = (Get-FileHash -Algorithm SHA256 -Path $exe).Hash.ToLowerInvariant()
   [System.IO.File]::WriteAllText(
     "$PWD\SHA256SUMS.txt",
     "$hash  $(Split-Path $exe -Leaf)`n",
     [System.Text.UTF8Encoding]::new($false)
   )
   ```

The installer is **unsigned**; no Authenticode certificate is configured.
Do not add signing claims to release notes unless a certificate is actually
used.

## Continuous Integration / Release

`.github/workflows/build.yml` runs on pushes to `main`, pull requests, version
tags (`v*`), and manual dispatch on `windows-latest`:

1. `npm ci`, `npm audit --audit-level=high`, `npm run build`, `npm test`
2. Prebuilt `cargo-audit 0.23.0`, `cargo audit --file src-tauri/Cargo.lock`
3. `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`,
   `cargo test --lib`
4. `npx tauri build --target x86_64-pc-windows-msvc --bundles nsis`
5. Generate `SHA256SUMS.txt`
6. Upload installer + checksum as workflow artifact (always) and attach them to
   a GitHub Release for `v*` tags.

## Local Development Notes (this repository’s authoring host)

- Windows ARM64 with MSYS2 clang toolchain can compile/run the Rust library
  tests via `cargo +stable-aarch64-pc-windows-gnullvm test --lib` (with
  `C:\msys64\clangarm64\bin` and `C:\msys64\usr\bin` on `PATH`). Plain
  `cargo test` fails at cdylib link on that host with `ld.lld: too many exported
  symbols`; that is a host/toolchain limitation, not a source failure.
- Full x64 MSVC build/test/clippy/format/audit runs are executed by the GitHub
  Actions workflow.

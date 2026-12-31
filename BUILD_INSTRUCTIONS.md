# Build Instructions — KeyManager v1.0.0

## Prerequisites

### Native Windows x64 Build
- Node.js 20+ & npm
- Rust stable toolchain (`rustup`, MSVC `x86_64-pc-windows-msvc`)
- Visual Studio Build Tools 2022 (Desktop development with C++)
- NSIS 3.09+ (downloaded automatically by Tauri on Windows if missing)

### Cross-Compiling Windows x64 NSIS Installer on Debian/Ubuntu Linux
- Node.js 20+ & npm
- Rust stable + `rustup target add x86_64-pc-windows-msvc`
- `cargo install --locked cargo-xwin`
- System packages: `nsis`, `clang`, `lld`, `llvm`, `pkg-config`, `build-essential`
- (For running `cargo test` natively on Linux): `libwebkit2gtk-4.1-dev`, `libgtk-3-dev`, `libayatana-appindicator3-dev`, `librsvg2-dev`

## Build & Test Steps

1. Install frontend dependencies:
   ```bash
   npm ci
   ```
2. Build and typecheck the React + TypeScript frontend:
   ```bash
   npm run build
   ```
3. Run the Rust unit & cryptographic security test suite:
   ```bash
   cargo test --manifest-path src-tauri/Cargo.toml
   ```
4. Build the Windows x64 binary and NSIS installer:
   - **On Windows**:
     ```powershell
     npx tauri build --bundles nsis
     ```
   - **On Linux (cross-compiling via cargo-xwin)**:
     ```bash
     npx tauri build --runner cargo-xwin --target x86_64-pc-windows-msvc --bundles nsis
     ```

The installer is generated at:
`src-tauri/target/x86_64-pc-windows-msvc/release/bundle/nsis/KeyManager_1.0.0_x64-setup.exe`

# FrameAssembly Packaging & Release Guide (`v3.9.0`)

Maintainer reference for distributing **FrameAssembly** (`frameassembly` v3.9.0, [`https://frameassembly-lang.dev/`](https://frameassembly-lang.dev/), [`https://github.com/SteveWinschel/FrameAssembly`](https://github.com/SteveWinschel/FrameAssembly)). For end-user CLI installs, recommend `cargo install frameassembly`.

## Packaging Targets

| Target | Files & Destination | Notes |
| :--- | :--- | :--- |
| **Crates.io** | `Cargo.toml` (`crates.io/crates/frameassembly`) | Primary CLI/library install (`cargo install frameassembly`, `cargo publish --locked`); excludes `docs/`, `datasets/`, `skills/`, `llms*.txt`, and IDE subcrates. |
| **Debian / Ubuntu (`.deb`)** | `contrib/packaging/apt/build-deb.sh` | Generates `DEBIAN/control`, `postinst`/`postrm`, and bundles `contrib/mime/text-vnd.frameassembly.xml`, `contrib/magic/frameassembly.magic`, and Bash/Zsh/Fish completions. |
| **Homebrew** | `contrib/packaging/homebrew/Formula/frameassembly.rb` | Multi-arch macOS/Linux formula synced to `SteveWinschel/homebrew-tap-FrameAssembly`. |
| **Scoop** | `contrib/packaging/scoop/frameassembly.json` | Windows `64bit`/`arm64` manifest (`"checkver": { "github": "https://github.com/SteveWinschel/FrameAssembly" }`) synced to `bucket/` in `SteveWinschel/homebrew-tap-FrameAssembly`. |
| **WASM (`NPM`)** | `frameassembly-wasm/` (`package.json`, `Cargo.toml`) | WebAssembly compiler (`wasm-pack build --release --target web -- --locked`) published to NPM and synced into `frameassembly-vscode`. |
| **VS Code Marketplace** | `frameassembly-vscode/` (`SteveWinschel.frameassembly-vscode`) | Packages `.vsix` with `wasm/` runtime via `npm run sync-wasm` and `@vscode/vsce`. |

## Checksums & Automated Release Workflow (`.github/workflows/release.yml`)

Pushing a `Cargo.toml` change to `main` (or running `workflow_dispatch`) builds 6 native archives, `.deb` packages, `frameassembly-wasm`, and `frameassembly-vscode.vsix`, generates `SHA256SUMS.txt` and SLSA provenance, and tags `v<version>`. Optional secrets or OIDC Trusted Publishing enable `CARGO_REGISTRY_TOKEN` (Crates.io), `NPM_TOKEN` / NPM OIDC (`frameassembly-wasm`), `VSCE_PAT` / `--oidc` (`SteveWinschel.frameassembly-vscode`), and `HOMEBREW_TAP_TOKEN` (Homebrew + Scoop tap sync).

`contrib/packaging/update-checksums.sh` reads `SHA256SUMS.txt` and updates versions and SHA-256 digests in the Homebrew formula and Scoop manifest:

```bash
./contrib/packaging/update-checksums.sh --sums-file path/to/SHA256SUMS.txt 3.9.0
```

## Local Build & Verification

```bash
# Build Debian .deb package (amd64 or arm64; version defaults to Cargo.toml when omitted)
contrib/packaging/apt/build-deb.sh 3.9.0 target/release/frameassembly amd64 dist/

# Package unified WASM + VSIX locally
npm --prefix frameassembly-vscode run sync-wasm
(mkdir -p dist && cd frameassembly-vscode && npx --yes @vscode/vsce package --no-git-tag-version --no-update-package-json -o ../dist/frameassembly-vscode.vsix)

# Validate packaging scripts and manifests
bash -n contrib/packaging/apt/build-deb.sh
bash -n contrib/packaging/update-checksums.sh
jq . contrib/packaging/scoop/frameassembly.json
```

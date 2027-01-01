# FrameAssembly Shell Tab Completions (`v4.0.0`)

Tab completion scripts for the lean file-based `frameassembly` `v4.0.0` CLI (`new`, `show`, `reverse`, `update`, `-o`/`--output`, `-c`/`--confidential` plus `--save-key`/`--key` on `reverse -c`, `-h`/`--help`, `-V`/`--version`, implicit `.frasm`/`.pcap`/`.pcapng` paths) across **Bash**, **Zsh**, **Fish**, and **PowerShell**. `install.sh` and `.deb` packages install Unix completions automatically, GitHub Release archives bundle `completions/`, and `frameassembly update` refreshes completions already installed on disk.

## Manual Installation

### Bash
```bash
mkdir -p "${XDG_DATA_HOME:-$HOME/.local/share}/bash-completion/completions"
cp contrib/completions/frameassembly.bash "${XDG_DATA_HOME:-$HOME/.local/share}/bash-completion/completions/frameassembly"
```

### Zsh
```zsh
mkdir -p "${ZDOTDIR:-$HOME}/.zfunc"
cp contrib/completions/_frameassembly "${ZDOTDIR:-$HOME}/.zfunc/_frameassembly"
# In ~/.zshrc before compinit: fpath=("$HOME/.zfunc" $fpath) && autoload -Uz compinit && compinit
```

### Fish
```fish
mkdir -p "${XDG_CONFIG_HOME:-$HOME/.config}/fish/completions"
cp contrib/completions/frameassembly.fish "${XDG_CONFIG_HOME:-$HOME/.config}/fish/completions/frameassembly.fish"
```

### PowerShell
```powershell
New-Item -ItemType Directory -Force -Path (Split-Path -Parent $PROFILE) | Out-Null
Copy-Item contrib/completions/frameassembly.ps1 (Join-Path (Split-Path -Parent $PROFILE) "frameassembly.ps1")
Add-Content -Path $PROFILE -Value '. (Join-Path (Split-Path -Parent $PROFILE) "frameassembly.ps1")'
```

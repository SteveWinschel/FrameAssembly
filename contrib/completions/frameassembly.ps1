# PowerShell tab completion for frameassembly
# https://github.com/SteveWinschel/FrameAssembly

Register-ArgumentCompleter -Native -CommandName frameassembly -ScriptBlock {
    param($wordToComplete, $commandAst, $cursorPosition)

    $subcommands = @(
        @{ Name = 'new';     Description = 'Create a new starter .frasm file from the default template' }
        @{ Name = 'show';    Description = 'Inspect a .frasm file or .pcap/.pcapng capture as a packet ladder' }
        @{ Name = 'reverse'; Description = 'Reverse a .pcap or .pcapng capture into .frasm code' }
        @{ Name = 'update';  Description = 'Update frameassembly to the newest release' }
    )

    $globalFlags = @(
        @{ Name = '-h';        Description = 'Print help' }
        @{ Name = '--help';    Description = 'Print help' }
        @{ Name = '-V';        Description = 'Print version' }
        @{ Name = '--version'; Description = 'Print version' }
    )
    $outputFlags = @(
        @{ Name = '-o';       Description = 'Output file path' }
        @{ Name = '--output'; Description = 'Output file path' }
    )
    $reverseFlags = @(
        @{ Name = '-c';             Description = 'Interactively select confidential categories to obfuscate or cut [Y/n]' }
        @{ Name = '--confidential'; Description = 'Interactively select confidential categories to obfuscate or cut [Y/n]' }
        @{ Name = '--key';          Description = 'Load a 64-hex Crypto-PAn keyfile (requires -c)' }
        @{ Name = '--save-key';     Description = 'Save a newly generated 64-hex Crypto-PAn keyfile (requires -c)' }
    )

    $elements = $commandAst.CommandElements
    $argIndex = if ([string]::IsNullOrEmpty($wordToComplete)) {
        $elements.Count
    } else {
        $elements.Count - 1
    }

    function Complete-FilteredPaths([string]$Prefix, [string[]]$Extensions, [string]$ResultPrefix = '') {
        $searchPattern = "${Prefix}*"
        Get-ChildItem -Path $searchPattern -ErrorAction SilentlyContinue | ForEach-Object {
            if ($_.PSIsContainer) {
                $dirVal = if ($Prefix.Contains([IO.Path]::DirectorySeparatorChar) -or $Prefix.Contains('/')) {
                    $_.FullName
                } else {
                    $_.Name
                }
                $sep = [IO.Path]::DirectorySeparatorChar
                [System.Management.Automation.CompletionResult]::new(
                    "${ResultPrefix}${dirVal}${sep}",
                    "${dirVal}${sep}",
                    'ProviderContainer',
                    $_.FullName
                )
            } elseif ($Extensions -contains $_.Extension.ToLowerInvariant()) {
                $fileVal = if ($Prefix.Contains([IO.Path]::DirectorySeparatorChar) -or $Prefix.Contains('/')) {
                    $_.FullName
                } else {
                    $_.Name
                }
                [System.Management.Automation.CompletionResult]::new(
                    "${ResultPrefix}${fileVal}",
                    $_.Name,
                    'ProviderItem',
                    $_.FullName
                )
            }
        }
    }

    function Complete-Items([hashtable[]]$Items, [string]$Prefix) {
        foreach ($item in $Items) {
            if ($item.Name -like "${Prefix}*") {
                [System.Management.Automation.CompletionResult]::new(
                    $item.Name,
                    $item.Name,
                    'ParameterValue',
                    $item.Description
                )
            }
        }
    }

    $sub = $null
    $posCount = 0
    $skipNext = $false
    $hasOutputFlag = $false
    $hasKeyFlag = $false
    $prevToken = ''
    for ($i = 1; $i -lt $argIndex; $i++) {
        $token = $elements[$i].Extent.Text
        $prevToken = $token
        if ($skipNext) {
            $skipNext = $false
            continue
        }
        if ($token -eq '-o' -or $token -eq '--output') {
            $hasOutputFlag = $true
            $skipNext = $true
            continue
        }
        if ($token.StartsWith('--output=') -or ($token.StartsWith('-o') -and $token.Length -gt 2)) {
            $hasOutputFlag = $true
            continue
        }
        if ($token -eq '--key' -or $token -eq '--save-key') {
            $hasKeyFlag = $true
            $skipNext = $true
            continue
        }
        if ($token.StartsWith('--key=') -or $token.StartsWith('--save-key=')) {
            $hasKeyFlag = $true
            continue
        }
        if ($token.StartsWith('-')) {
            continue
        }
        if ($null -eq $sub) {
            $sub = $token
        }
        $posCount++
    }

    if ($prevToken -eq '-o' -or $prevToken -eq '--output') {
        if ($sub -eq 'reverse') {
            Complete-FilteredPaths $wordToComplete @('.frasm')
        } else {
            Complete-FilteredPaths $wordToComplete @('.pcap', '.pcapng')
        }
        return
    }
    if ($prevToken -eq '--key' -or $prevToken -eq '--save-key') {
        Get-ChildItem -Path "${wordToComplete}*" -ErrorAction SilentlyContinue | ForEach-Object {
            $itemVal = if ($wordToComplete.Contains([IO.Path]::DirectorySeparatorChar) -or $wordToComplete.Contains('/')) { $_.FullName } else { $_.Name }
            $kind = if ($_.PSIsContainer) { 'ProviderContainer' } else { 'ProviderItem' }
            [System.Management.Automation.CompletionResult]::new($itemVal, $_.Name, $kind, $_.FullName)
        }
        return
    }

    if ($wordToComplete.StartsWith('--output=')) {
        $valuePrefix = $wordToComplete.Substring('--output='.Length)
        if ($sub -eq 'reverse') {
            Complete-FilteredPaths $valuePrefix @('.frasm') '--output='
        } elseif ($null -eq $sub -or @('show', 'update') -notcontains $sub) {
            Complete-FilteredPaths $valuePrefix @('.pcap', '.pcapng') '--output='
        }
        return
    }
    if ($wordToComplete.StartsWith('--key=') -or $wordToComplete.StartsWith('--save-key=')) {
        $eqIdx = $wordToComplete.IndexOf('=')
        $resPrefix = $wordToComplete.Substring(0, $eqIdx + 1)
        $valPrefix = $wordToComplete.Substring($eqIdx + 1)
        Get-ChildItem -Path "${valPrefix}*" -ErrorAction SilentlyContinue | ForEach-Object {
            $itemVal = if ($valPrefix.Contains([IO.Path]::DirectorySeparatorChar) -or $valPrefix.Contains('/')) { $_.FullName } else { $_.Name }
            $kind = if ($_.PSIsContainer) { 'ProviderContainer' } else { 'ProviderItem' }
            [System.Management.Automation.CompletionResult]::new("${resPrefix}${itemVal}", $_.Name, $kind, $_.FullName)
        }
        return
    }

    if ($null -eq $sub) {
        Complete-Items $globalFlags $wordToComplete
        if (-not $hasOutputFlag) {
            Complete-Items $outputFlags $wordToComplete
        }
        if (-not $wordToComplete.StartsWith('-')) {
            if (-not $hasOutputFlag) {
                Complete-Items $subcommands $wordToComplete
            }
            Complete-FilteredPaths $wordToComplete @('.frasm')
        }
        return
    }

    switch ($sub) {
        'new' {
            Complete-Items $globalFlags $wordToComplete
            if ($posCount -eq 1 -and -not $wordToComplete.StartsWith('-')) {
                Complete-FilteredPaths $wordToComplete @('.frasm')
            }
        }
        'show' {
            Complete-Items $globalFlags $wordToComplete
            if ($posCount -eq 1 -and -not $wordToComplete.StartsWith('-')) {
                Complete-FilteredPaths $wordToComplete @('.frasm', '.pcap', '.pcapng')
            }
        }
        'reverse' {
            Complete-Items $globalFlags $wordToComplete
            if ($hasKeyFlag) {
                Complete-Items ($reverseFlags | Where-Object { $_.Name -in @('-c', '--confidential') }) $wordToComplete
            } else {
                Complete-Items $reverseFlags $wordToComplete
            }
            if (-not $hasOutputFlag) {
                Complete-Items $outputFlags $wordToComplete
            }
            if (-not $wordToComplete.StartsWith('-')) {
                if ($posCount -eq 1) {
                    Complete-FilteredPaths $wordToComplete @('.pcap', '.pcapng')
                } elseif ($posCount -eq 2 -and -not $hasOutputFlag) {
                    Complete-FilteredPaths $wordToComplete @('.frasm')
                }
            }
        }
        'update' {
            Complete-Items $globalFlags $wordToComplete
        }
        default {
            Complete-Items $globalFlags $wordToComplete
            if (-not $hasOutputFlag) {
                Complete-Items $outputFlags $wordToComplete
            }
            if ($posCount -eq 1 -and -not $hasOutputFlag -and -not $wordToComplete.StartsWith('-')) {
                Complete-FilteredPaths $wordToComplete @('.pcap', '.pcapng')
            }
        }
    }
}

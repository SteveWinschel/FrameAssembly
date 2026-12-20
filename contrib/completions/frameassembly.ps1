# PowerShell tab completion for frameassembly
# https://github.com/SteveWinschel/FrameAssembly

Register-ArgumentCompleter -Native -CommandName frameassembly -ScriptBlock {
    param($wordToComplete, $commandAst, $cursorPosition)

    $subcommands = @(
        @{ Name = 'show';    Description = 'Inspect a .frasm file or .pcap/.pcapng capture (or - for stdin) as a packet ladder' }
        @{ Name = 'reverse'; Description = 'Reverse a .pcap or .pcapng capture (or - for stdin) into .frasm code' }
        @{ Name = 'update';  Description = 'Update frameassembly to the newest release' }
        @{ Name = 'version'; Description = 'Print the FrameAssembly version' }
        @{ Name = 'help';    Description = 'Print help for FrameAssembly or a subcommand' }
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

    function Complete-StdioDash([string]$Prefix, [string]$Description, [string]$ResultPrefix = '') {
        if ($Prefix -eq '-') {
            [System.Management.Automation.CompletionResult]::new("${ResultPrefix}-", '-', 'ParameterValue', $Description)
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
        if ($token -ne '-' -and $token.StartsWith('-')) {
            continue
        }
        if ($null -eq $sub) {
            $sub = $token
        }
        $posCount++
    }

    if ($prevToken -eq '-o' -or $prevToken -eq '--output') {
        if ($sub -eq 'reverse') {
            Complete-StdioDash $wordToComplete 'Write .frasm code to stdout'
            Complete-FilteredPaths $wordToComplete @('.frasm')
        } else {
            Complete-StdioDash $wordToComplete 'Write PCAPNG capture to stdout'
            Complete-FilteredPaths $wordToComplete @('.pcap', '.pcapng')
        }
        return
    }

    if ($wordToComplete.StartsWith('--output=')) {
        $valuePrefix = $wordToComplete.Substring('--output='.Length)
        if ($sub -eq 'reverse') {
            Complete-StdioDash $valuePrefix 'Write .frasm code to stdout' '--output='
            Complete-FilteredPaths $valuePrefix @('.frasm') '--output='
        } elseif ($null -eq $sub -or @('show', 'update', 'version', 'help') -notcontains $sub) {
            Complete-StdioDash $valuePrefix 'Write PCAPNG capture to stdout' '--output='
            Complete-FilteredPaths $valuePrefix @('.pcap', '.pcapng') '--output='
        }
        return
    }

    if ($null -eq $sub) {
        Complete-Items $globalFlags $wordToComplete
        if (-not $hasOutputFlag) {
            Complete-Items $outputFlags $wordToComplete
        }
        if (-not ($wordToComplete.Length -gt 1 -and $wordToComplete.StartsWith('-'))) {
            if (-not $hasOutputFlag) {
                Complete-Items $subcommands $wordToComplete
            }
            Complete-StdioDash $wordToComplete 'Read .frasm code from stdin'
            Complete-FilteredPaths $wordToComplete @('.frasm')
        }
        return
    }

    switch ($sub) {
        'show' {
            Complete-Items $globalFlags $wordToComplete
            if ($posCount -eq 1 -and -not ($wordToComplete.Length -gt 1 -and $wordToComplete.StartsWith('-'))) {
                Complete-StdioDash $wordToComplete 'Read .frasm or capture from stdin'
                Complete-FilteredPaths $wordToComplete @('.frasm', '.pcap', '.pcapng')
            }
        }
        'reverse' {
            Complete-Items $globalFlags $wordToComplete
            Complete-Items $reverseFlags $wordToComplete
            if (-not $hasOutputFlag) {
                Complete-Items $outputFlags $wordToComplete
            }
            if (-not ($wordToComplete.Length -gt 1 -and $wordToComplete.StartsWith('-'))) {
                if ($posCount -eq 1) {
                    Complete-StdioDash $wordToComplete 'Read capture from stdin'
                    Complete-FilteredPaths $wordToComplete @('.pcap', '.pcapng')
                } elseif ($posCount -eq 2 -and -not $hasOutputFlag) {
                    Complete-StdioDash $wordToComplete 'Write .frasm code to stdout'
                    Complete-FilteredPaths $wordToComplete @('.frasm')
                }
            }
        }
        'help' {
            Complete-Items $globalFlags $wordToComplete
            if ($posCount -eq 1 -and -not ($wordToComplete.Length -gt 1 -and $wordToComplete.StartsWith('-'))) {
                Complete-Items $subcommands $wordToComplete
            }
        }
        'update' {
            Complete-Items $globalFlags $wordToComplete
        }
        'version' {
            Complete-Items $globalFlags $wordToComplete
        }
        default {
            Complete-Items $globalFlags $wordToComplete
            if (-not $hasOutputFlag) {
                Complete-Items $outputFlags $wordToComplete
            }
            if ($posCount -eq 1 -and -not $hasOutputFlag -and -not ($wordToComplete.Length -gt 1 -and $wordToComplete.StartsWith('-'))) {
                Complete-StdioDash $wordToComplete 'Write PCAPNG capture to stdout'
                Complete-FilteredPaths $wordToComplete @('.pcap', '.pcapng')
            }
        }
    }
}

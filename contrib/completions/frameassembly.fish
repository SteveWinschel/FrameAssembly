# fish completion for frameassembly(1)
# https://github.com/SteveWinschel/FrameAssembly

complete -c frameassembly -f

function __fish_frameassembly_positionals
    set -l tokens (commandline -opc)
    set -l skip_next 0
    for token in $tokens[2..-1]
        if test $skip_next -eq 1
            set skip_next 0
            continue
        end
        switch "$token"
            case -o --output
                set skip_next 1
                continue
            case '--output=*' '-o?*' -h --help -V --version -c --confidential
                continue
            case '-?*'
                continue
            case '*'
                printf '%s\n' "$token"
        end
    end
end

function __fish_frameassembly_has_output_flag
    set -l tokens (commandline -opc)
    for token in $tokens[2..-1]
        switch "$token"
            case -o --output '--output=*' '-o?*'
                return 0
        end
    end
    return 1
end

function __fish_frameassembly_expect_output_value
    set -l tokens (commandline -opc)
    test (count $tokens) -ge 2
    and contains -- "$tokens[-1]" -o --output
end

function __fish_frameassembly_pos1
    not __fish_frameassembly_expect_output_value
    and test (count (__fish_frameassembly_positionals)) -eq 0
end

function __fish_frameassembly_subcmd_arg
    set -l expected_sub $argv[1]
    set -l expected_arg_idx $argv[2]
    set -l positionals (__fish_frameassembly_positionals)
    set -l expected_count (math 1 + $expected_arg_idx)
    not __fish_frameassembly_expect_output_value
    and test (count $positionals) -eq $expected_count
    and test "$positionals[1]" = "$expected_sub"
end

function __fish_frameassembly_in_subcmd
    set -l expected_sub $argv[1]
    set -l positionals (__fish_frameassembly_positionals)
    test (count $positionals) -ge 1
    and test "$positionals[1]" = "$expected_sub"
end

function __fish_frameassembly_in_root
    set -l positionals (__fish_frameassembly_positionals)
    test (count $positionals) -eq 0
    or not contains -- "$positionals[1]" show reverse update version help
end

function __fish_frameassembly_default_output_arg
    set -l positionals (__fish_frameassembly_positionals)
    not __fish_frameassembly_expect_output_value
    and not __fish_frameassembly_has_output_flag
    and test (count $positionals) -eq 1
    and not contains -- "$positionals[1]" show reverse update version help
end

function __fish_frameassembly_frasm_files
    __fish_complete_suffix .frasm
end

function __fish_frameassembly_pcap_files
    __fish_complete_suffix .pcap
    __fish_complete_suffix .pcapng
end

function __fish_frameassembly_show_inputs
    __fish_complete_suffix .frasm
    __fish_complete_suffix .pcap
    __fish_complete_suffix .pcapng
end

function __fish_frameassembly_stdio_dash
    if test (commandline -ct) = "-"
        printf '%s\n' -
    end
end

# Global flags (-h/--help and -V/--version)
complete -c frameassembly -s h -l help -d "Print help"
complete -c frameassembly -s V -l version -d "Print version"

# Root -o/--output completing .pcap/.pcapng paths (or '-' for stdout PCAPNG)
complete -c frameassembly -n "__fish_frameassembly_in_root; and not __fish_frameassembly_has_output_flag" -s o -l output -r -d "Output .pcap/.pcapng path (or '-' for stdout PCAPNG)"
complete -c frameassembly -n "__fish_frameassembly_expect_output_value; and __fish_frameassembly_in_root" -a "(__fish_frameassembly_pcap_files)"
complete -c frameassembly -n "__fish_frameassembly_expect_output_value; and __fish_frameassembly_in_root" -a "(__fish_frameassembly_stdio_dash)" -d "Write PCAPNG capture to stdout"

# Position 1: .frasm files/directories, '-' (stdin), + 5 subcommands
complete -c frameassembly -n "__fish_frameassembly_pos1" -a "(__fish_frameassembly_frasm_files)"
complete -c frameassembly -n "__fish_frameassembly_pos1" -a "(__fish_frameassembly_stdio_dash)" -d "Read .frasm code from stdin"
complete -c frameassembly -n "__fish_frameassembly_pos1; and not __fish_frameassembly_has_output_flag" -a show -d "Inspect a .frasm file or .pcap/.pcapng capture (or - for stdin)"
complete -c frameassembly -n "__fish_frameassembly_pos1; and not __fish_frameassembly_has_output_flag" -a reverse -d "Reverse a .pcap or .pcapng capture (or - for stdin) into .frasm code"
complete -c frameassembly -n "__fish_frameassembly_pos1; and not __fish_frameassembly_has_output_flag" -a update -d "Update frameassembly to the newest release"
complete -c frameassembly -n "__fish_frameassembly_pos1; and not __fish_frameassembly_has_output_flag" -a version -d "Print the FrameAssembly version"
complete -c frameassembly -n "__fish_frameassembly_pos1; and not __fish_frameassembly_has_output_flag" -a help -d "Print help for FrameAssembly or a subcommand"

# Default root command: frameassembly <input.frasm|-> [output.pcap|-]
complete -c frameassembly -n "__fish_frameassembly_default_output_arg" -a "(__fish_frameassembly_pcap_files)"
complete -c frameassembly -n "__fish_frameassembly_default_output_arg" -a "(__fish_frameassembly_stdio_dash)" -d "Write PCAPNG capture to stdout"

# show <input.frasm|capture.pcap|capture.pcapng|->
complete -c frameassembly -n "__fish_frameassembly_subcmd_arg show 1" -a "(__fish_frameassembly_show_inputs)"
complete -c frameassembly -n "__fish_frameassembly_subcmd_arg show 1" -a "(__fish_frameassembly_stdio_dash)" -d "Read .frasm or capture from stdin"

# reverse [-c|--confidential] [-o|--output <FILE>] <input.pcap|-> [output.frasm|-]
complete -c frameassembly -n "__fish_frameassembly_in_subcmd reverse" -s c -l confidential -d "Interactively select confidential categories to obfuscate or cut [Y/n]"
complete -c frameassembly -n "__fish_frameassembly_in_subcmd reverse; and not __fish_frameassembly_has_output_flag" -s o -l output -r -d "Output .frasm path (or '-' for stdout)"
complete -c frameassembly -n "__fish_frameassembly_expect_output_value; and __fish_frameassembly_in_subcmd reverse" -a "(__fish_frameassembly_frasm_files)"
complete -c frameassembly -n "__fish_frameassembly_expect_output_value; and __fish_frameassembly_in_subcmd reverse" -a "(__fish_frameassembly_stdio_dash)" -d "Write .frasm code to stdout"
complete -c frameassembly -n "__fish_frameassembly_subcmd_arg reverse 1" -a "(__fish_frameassembly_pcap_files)"
complete -c frameassembly -n "__fish_frameassembly_subcmd_arg reverse 1" -a "(__fish_frameassembly_stdio_dash)" -d "Read capture from stdin"
complete -c frameassembly -n "__fish_frameassembly_subcmd_arg reverse 2; and not __fish_frameassembly_has_output_flag" -a "(__fish_frameassembly_frasm_files)"
complete -c frameassembly -n "__fish_frameassembly_subcmd_arg reverse 2; and not __fish_frameassembly_has_output_flag" -a "(__fish_frameassembly_stdio_dash)" -d "Write .frasm code to stdout"

# help [subcommand]
complete -c frameassembly -n "__fish_frameassembly_subcmd_arg help 1" -a "show reverse update version help"

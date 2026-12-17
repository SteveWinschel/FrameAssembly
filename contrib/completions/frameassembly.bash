# bash completion for frameassembly(1)                     -*- shell-script -*-
# https://github.com/SteveWinschel/FrameAssembly

_frameassembly_complete_files() {
    local cur="$1"
    local mode="$2"
    local item

    compopt -o filenames 2>/dev/null || true
    COMPREPLY=()

    while IFS= read -r item; do
        [ -z "$item" ] && continue
        if [ -d "$item" ]; then
            COMPREPLY+=("$item")
            continue
        fi
        case "$mode" in
            frasm)
                case "$item" in
                    *.frasm|*.[fF][rR][aA][sS][mM]) COMPREPLY+=("$item") ;;
                esac
                ;;
            pcap)
                case "$item" in
                    *.pcap|*.pcapng|*.[pP][cC][aA][pP]|*.[pP][cC][aA][pP][nN][gG]) COMPREPLY+=("$item") ;;
                esac
                ;;
            show)
                case "$item" in
                    *.frasm|*.pcap|*.pcapng|*.[fF][rR][aA][sS][mM]|*.[pP][cC][aA][pP]|*.[pP][cC][aA][pP][nN][gG]) COMPREPLY+=("$item") ;;
                esac
                ;;
        esac
    done < <(compgen -f -- "$cur")

    if [ "$cur" = "-" ]; then
        COMPREPLY+=("-")
    fi
}

_frameassembly() {
    local cur subcmd
    COMPREPLY=()
    cur="${COMP_WORDS[COMP_CWORD]}"

    if [ "$COMP_CWORD" -eq 1 ]; then
        _frameassembly_complete_files "$cur" "frasm"
        # shellcheck disable=SC2207
        COMPREPLY+=($(compgen -W "show reverse update version help" -- "$cur"))
        return 0
    fi

    subcmd="${COMP_WORDS[1]}"
    case "$subcmd" in
        show)
            if [ "$COMP_CWORD" -eq 2 ]; then
                _frameassembly_complete_files "$cur" "show"
            fi
            ;;
        reverse)
            case "$COMP_CWORD" in
                2) _frameassembly_complete_files "$cur" "pcap" ;;
                3) _frameassembly_complete_files "$cur" "frasm" ;;
            esac
            ;;
        help)
            if [ "$COMP_CWORD" -eq 2 ]; then
                compopt +o filenames 2>/dev/null || true
                # shellcheck disable=SC2207
                COMPREPLY=($(compgen -W "show reverse update version help" -- "$cur"))
            fi
            ;;
        update|version|-?*)
            COMPREPLY=()
            ;;
        *)
            if [ "$COMP_CWORD" -eq 2 ]; then
                _frameassembly_complete_files "$cur" "pcap"
            fi
            ;;
    esac
    return 0
}

complete -F _frameassembly frameassembly

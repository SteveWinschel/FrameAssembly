# bash completion for frameassembly(1)                     -*- shell-script -*-
# https://github.com/SteveWinschel/FrameAssembly

_frameassembly_complete_files() {
    local cur="$1"
    local mode="$2"
    local prefix="${3:-}"
    local item

    compopt -o filenames 2>/dev/null || true

    while IFS= read -r item; do
        [ -z "$item" ] && continue
        if [ -d "$item" ]; then
            COMPREPLY+=("${prefix}${item}")
            continue
        fi
        case "$mode" in
            frasm)
                case "$item" in
                    *.frasm|*.[fF][rR][aA][sS][mM]) COMPREPLY+=("${prefix}${item}") ;;
                esac
                ;;
            pcap)
                case "$item" in
                    *.pcap|*.pcapng|*.[pP][cC][aA][pP]|*.[pP][cC][aA][pP][nN][gG]) COMPREPLY+=("${prefix}${item}") ;;
                esac
                ;;
            show)
                case "$item" in
                    *.frasm|*.pcap|*.pcapng|*.[fF][rR][aA][sS][mM]|*.[pP][cC][aA][pP]|*.[pP][cC][aA][pP][nN][gG]) COMPREPLY+=("${prefix}${item}") ;;
                esac
                ;;
        esac
    done < <(compgen -f -- "$cur")

    if [ "$cur" = "-" ]; then
        COMPREPLY+=("${prefix}-")
    fi
}

_frameassembly_add_words() {
    local cur="$1"
    shift
    local word
    for word in "$@"; do
        case "$word" in
            "$cur"*) COMPREPLY+=("$word") ;;
        esac
    done
}

_frameassembly() {
    local cur prev subcmd word index pos_count skip_next has_output_flag
    COMPREPLY=()
    cur="${COMP_WORDS[COMP_CWORD]}"
    prev=""
    if [ "$COMP_CWORD" -gt 0 ]; then
        prev="${COMP_WORDS[COMP_CWORD - 1]}"
    fi

    subcmd=""
    pos_count=0
    skip_next=0
    has_output_flag=0

    for ((index = 1; index < COMP_CWORD; index++)); do
        word="${COMP_WORDS[index]}"
        if [ "$skip_next" -eq 1 ]; then
            skip_next=0
            continue
        fi
        case "$word" in
            -o|--output)
                has_output_flag=1
                skip_next=1
                continue
                ;;
            --output=*|-o?*)
                has_output_flag=1
                continue
                ;;
            -h|--help|-V|--version|-c|--confidential|-?*)
                continue
                ;;
            *)
                if [ -z "$subcmd" ]; then
                    subcmd="$word"
                fi
                pos_count=$((pos_count + 1))
                ;;
        esac
    done

    if [ "$prev" = "-o" ] || [ "$prev" = "--output" ]; then
        if [ "$subcmd" = "reverse" ]; then
            _frameassembly_complete_files "$cur" "frasm"
        else
            _frameassembly_complete_files "$cur" "pcap"
        fi
        return 0
    fi

    case "$cur" in
        --output=*)
            if [ "$subcmd" = "reverse" ]; then
                _frameassembly_complete_files "${cur#--output=}" "frasm" "--output="
            elif [ -z "$subcmd" ] || { [ "$subcmd" != "show" ] && [ "$subcmd" != "update" ] && [ "$subcmd" != "version" ] && [ "$subcmd" != "help" ]; }; then
                _frameassembly_complete_files "${cur#--output=}" "pcap" "--output="
            fi
            return 0
            ;;
    esac

    if [ -z "$subcmd" ]; then
        case "$cur" in
            -?*)
                compopt +o filenames 2>/dev/null || true
                if [ "$has_output_flag" -eq 0 ]; then
                    _frameassembly_add_words "$cur" -h --help -V --version -o --output
                else
                    _frameassembly_add_words "$cur" -h --help -V --version
                fi
                ;;
            *)
                _frameassembly_complete_files "$cur" "frasm"
                if [ "$has_output_flag" -eq 0 ]; then
                    _frameassembly_add_words "$cur" show reverse update version help -h --help -V --version -o --output
                else
                    _frameassembly_add_words "$cur" -h --help -V --version
                fi
                ;;
        esac
        return 0
    fi

    case "$subcmd" in
        show)
            case "$cur" in
                -?*)
                    compopt +o filenames 2>/dev/null || true
                    _frameassembly_add_words "$cur" -h --help -V --version
                    ;;
                *)
                    if [ "$pos_count" -eq 1 ]; then
                        _frameassembly_complete_files "$cur" "show"
                        if [ "$cur" = "-" ]; then
                            _frameassembly_add_words "$cur" -h --help -V --version
                        fi
                    fi
                    ;;
            esac
            ;;
        reverse)
            case "$cur" in
                -?*)
                    compopt +o filenames 2>/dev/null || true
                    if [ "$has_output_flag" -eq 0 ]; then
                        _frameassembly_add_words "$cur" -h --help -V --version -o --output -c --confidential
                    else
                        _frameassembly_add_words "$cur" -h --help -V --version -c --confidential
                    fi
                    ;;
                *)
                    case "$pos_count" in
                        1)
                            _frameassembly_complete_files "$cur" "pcap"
                            if [ "$cur" = "-" ]; then
                                if [ "$has_output_flag" -eq 0 ]; then
                                    _frameassembly_add_words "$cur" -h --help -V --version -o --output -c --confidential
                                else
                                    _frameassembly_add_words "$cur" -h --help -V --version -c --confidential
                                fi
                            fi
                            ;;
                        2)
                            if [ "$has_output_flag" -eq 0 ]; then
                                _frameassembly_complete_files "$cur" "frasm"
                            fi
                            if [ "$cur" = "-" ]; then
                                if [ "$has_output_flag" -eq 0 ]; then
                                    _frameassembly_add_words "$cur" -h --help -V --version -o --output -c --confidential
                                else
                                    _frameassembly_add_words "$cur" -h --help -V --version -c --confidential
                                fi
                            fi
                            ;;
                    esac
                    ;;
            esac
            ;;
        help)
            case "$cur" in
                -?*)
                    compopt +o filenames 2>/dev/null || true
                    _frameassembly_add_words "$cur" -h --help -V --version
                    ;;
                *)
                    if [ "$pos_count" -eq 1 ]; then
                        compopt +o filenames 2>/dev/null || true
                        _frameassembly_add_words "$cur" show reverse update version help
                    fi
                    ;;
            esac
            ;;
        update|version)
            compopt +o filenames 2>/dev/null || true
            _frameassembly_add_words "$cur" -h --help -V --version
            ;;
        *)
            case "$cur" in
                -?*)
                    compopt +o filenames 2>/dev/null || true
                    if [ "$has_output_flag" -eq 0 ]; then
                        _frameassembly_add_words "$cur" -h --help -V --version -o --output
                    else
                        _frameassembly_add_words "$cur" -h --help -V --version
                    fi
                    ;;
                *)
                    if [ "$pos_count" -eq 1 ] && [ "$has_output_flag" -eq 0 ]; then
                        _frameassembly_complete_files "$cur" "pcap"
                    fi
                    ;;
            esac
            ;;
    esac
    return 0
}

complete -F _frameassembly frameassembly

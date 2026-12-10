#!/bin/bash
dmidecodeHandles () {
    type="${1}"
    str=$(tcgRun dmidecode -t "$type" | grep -e '^Handle.*' | sed 's/Handle \(0x[0-9A-F^,]*\),.*/\1/' | tr "\n\r\t" ' ' | sed -e 's/^[[:space:]]*//' | sed -e 's/[[:space:]]*$//')
    local IFS=' '
    read -r -a tableHandles <<< "$str"

    echo "${tableHandles[*]}"
}
dmidecodeData () {
    handle="${1}"
    if  [[ $handle =~ ^0x[0-9A-Fa-f]+$ ]]; then
        str=$(tcgRun dmidecode -H "$handle" -u | awk '/Header and Data:/{f=1;next} /Strings/{f=0} f' | tr "\n\r\t" ' ' | tr -s ' ' | sed -e 's/^[[:space:]]*//' | sed -e 's/[[:space:]]*$//')
        local IFS=' '
        read -r -a tableData <<< "$str"

        echo "${tableData[*]}"
    fi
}
## Print one line per SMBIOS string of the structure, as dmidecode renders it, in string-number order.
## dmidecode -u prints each string as hex rows (16 bytes per row) ending with the 00 terminator, then the rendered
## text on the next line. Strings never contain 00, so a row ending in 00 is the string's last row and the line after
## it is that string's text. Selecting the text by position means string content (quotes, " 00 ") cannot shift indexes.
dmidecodeStrings () {
    handle="${1}"
    if  [[ $handle =~ ^0x[0-9A-Fa-f]+$ ]]; then
        tcgRun dmidecode -H "$handle" -u | LC_ALL=C awk '
            /^[[:space:]]*Strings:[[:space:]]*$/ { inStrings = 1; next }
            !inStrings { next }
            /^[^[:space:]]/ || /^[[:space:]]*$/ { exit }
            expectText {
                sub(/^[[:space:]]+/, ""); sub(/[[:space:]]+$/, "")
                # Remove only the pair of quotes dmidecode adds around the string.
                if (length($0) >= 2 && substr($0, 1, 1) == "\"" && substr($0, length($0), 1) == "\"") {
                    $0 = substr($0, 2, length($0) - 2)
                }
                print; expectText = 0; next
            }
            /^[[:space:]]*([0-9A-Fa-f][0-9A-Fa-f][[:space:]]+)*00[[:space:]]*$/ { expectText = 1; next }
        '
    fi
}
dmidecodeNumHandles () {
    local tableHandles=("$@")
    printf "%s" "${#tableHandles[@]}"
}
dmidecodeGetByte () {
    local index="${1}"
    shift
    local tableData=("$@")
    index=$(printf "%d" "$index")
    printf "%s" "${tableData[$index]}"
}
dmidecodeGetString () {
    local strref="${1}"
    shift
    local tableStrings=("$@")
    str=""
    if [[ $strref =~ ^[0-9A-Fa-f]+$ ]]; then
        strrefDec=$(printf "%d" "0x""$strref")
        lenDec=${#tableStrings[@]}
        if [ "$strrefDec" -le "$lenDec" ] && [ "$strrefDec" -gt 0 ]; then
            str="${tableStrings[$strrefDec-1]}"
            str=$(printf "%s" "$str" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')
        fi
    fi
    printf "%s" "$str"
}


# Examples:
#IFS=' ' read -r -a tableHandles <<< "$(dmidecodeHandles "1")"
#numHandles=$(dmidecodeNumHandles "${tableHandles[@]}")
#echo "numHandles: $numHandles"
#printf "tableHandles: %s\n" "${tableHandles[@]}"
#
#IFS=' ' read -r -a tableData <<< "$(dmidecodeData "${tableHandles[0]}")"
#printf "tableData: %s\n" "${tableData[@]}"
#
#mapfile -t tableStrings <<< "$(dmidecodeStrings "${tableHandles[0]}")"
#printf "tableStrings: %s\n" "${tableStrings[@]}"
#
#manufacturer="$(dmidecodeGetString "$(dmidecodeGetByte "0x4" "${tableData[@]}")" "${tableStrings[@]}")"
#model=$(dmidecodeGetString "$(dmidecodeGetByte "0x5" "${tableData[@]}")" "${tableStrings[@]}")
#serial=$(dmidecodeGetString "$(dmidecodeGetByte "0x7" "${tableData[@]}")" "${tableStrings[@]}")
#revision=$(dmidecodeGetString "$(dmidecodeGetByte "0x6" "${tableData[@]}")" "${tableStrings[@]}")
#printf "manufacturer: %s\n" "$manufacturer"
#printf "model: %s\n" "$model"
#printf "serial: %s\n" "$serial"
#printf "revision: %s\n" "$revision"

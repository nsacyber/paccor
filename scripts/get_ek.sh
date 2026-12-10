#!/bin/bash


## SET THESE ACCORDING TO YOUR TPM VERSION, AUTH SETTINGS, and EK NV INDEX
## Base constant values are chosen by default
TPM1_AUTH_SETTINGS=(-z)
TPM1_EK_NV_INDEX="0x1000f000"

TPM2_AUTH_SETTINGS=(-a 0x40000001) # Add auth parameters as set for your TPM. i.e. -P 2a2b2c
TPM2_EK_NV_INDEX="0x1c00002"


## Shouldn't need to alter the code below this line, unless your TPM 2.0 resource manager was launched with custom settings.
## stdout carries the certificate; every message goes to stderr.
if [ "$EUID" -ne 0 ]; then
    echo "Please run as root" >&2
    exit 1
fi

# Determine TPM version. Prefer the kernel's sysfs attribute; dmesg may be restricted or rotated.
TPM_VER_1_2=
TPM_VER_2_0=
sysfsTpmVersion=$(cat /sys/class/tpm/tpm0/tpm_version_major 2> /dev/null)
if [ "$sysfsTpmVersion" = "2" ]; then
    TPM_VER_2_0=1
elif [ "$sysfsTpmVersion" = "1" ]; then
    TPM_VER_1_2=1
else
    TPM_VER_1_2=$(dmesg | grep -i tpm | grep "1\.2")
    TPM_VER_2_0=$(dmesg | grep -i tpm | grep "2\.0")
fi

distCmd=
if [ "$(. /etc/os-release; echo $NAME)" = "Ubuntu" ]; then
  distCmd="apt" 
else
  distCmd="yum"
fi

if [ -z "$TPM_VER_1_2" ] && [ -z "$TPM_VER_2_0"  ]; then
    tpmServerActive=$(ps -aux | grep "tpm_server" | grep -v "grep")
    tpmAbrmdActive=$(ps -aux | grep "tpm2-abrmd" | grep -v "grep")
    tpm2NvreadpublicSuccess=$(tpm2_nvreadpublic &> /dev/null && echo "1")
    if [ -n "$tpmServerActive" ]; then
        TPM_VER_2_0=1
    elif [ -n "$tpmAbrmdActive" ]; then
        TPM_VER_2_0=1
    elif [ -n "$tpm2NvreadpublicSuccess" ]; then
        TPM_VER_2_0=1
    else
        echo "Could not detect version of TPM.  Please manually set in get_ek.sh" >&2
        exit 1
    fi
fi

ekCertSize=
nvBufferedRead=
maxReadSize=256
reader=
resourceMgrArgs=()
modeArgs=()

if [ -n "$TPM_VER_1_2" ]; then
    ekCertSize=$(tpm_nvinfo | sed -n -e "/""$TPM1_EK_NV_INDEX""/,\$p" | sed -e '/^[ \t\r\n]*$/,$d' | grep "Size" | sed -E 's/^Size[ ]+:[ ]*([0-9]+) .*$/\1/')
    reader=tpm1
    nvBufferedRead="1"
elif [ -n "$TPM_VER_2_0" ]; then 
    TPM2_TOOLS_VER_1=$("$distCmd" list installed tpm2-tools 2> /dev/null | grep --quiet -E "[ \t]+1\." && echo "1" || echo "")
    TPM2_TOOLS_VER_2=$("$distCmd" list installed tpm2-tools 2> /dev/null | grep --quiet -E "[ \t]+2\." && echo "1" || echo "") 
    TPM2_TOOLS_VER_3=$("$distCmd" list installed tpm2-tools 2> /dev/null | grep --quiet -E "[ \t]+3\." && echo "1" || echo "")
    TPM2_TOOLS_VER_4=$("$distCmd" list installed tpm2-tools 2> /dev/null | grep --quiet -E "[ \t]+[4-9]+\." && echo "1" || echo "")
    # Use tpm2_nvlist to see the size of the entry at the TPM2_EK_NV_INDEX
    if [ -n "$TPM2_TOOLS_VER_1" ] || [ -n "$TPM2_TOOLS_VER_2" ]; then
        resourceMgrActive=$(ps -aux | grep "resourcemgr" | grep -v "grep")
        if [ -z "$resourceMgrActive" ]; then
            echo "This version of tpm2-tools requires the resourcemgr service." >&2
            exit 1
        elif [ -n "$TPM2_TOOLS_VER_2" ]; then
            resourceMgrArgs=(-p 2323) # default
        fi
        ekCertSize=$(tpm2_nvlist "${resourceMgrArgs[@]}" | sed -n -e "/""$TPM2_EK_NV_INDEX""/,\$p" | sed -e '/}/,$d' | grep "size of" | sed 's/.*size.*://' | sed -e 's/^[[:space:]]*//' | sed -e 's/[[:space:]]$//')
        reader=tpm2-old
        nvBufferedRead="1"
    elif [ -n "$TPM2_TOOLS_VER_3" ] || [ -n "$TPM2_TOOLS_VER_4" ]; then
    	abrmdActive=$(ps -aux | grep "tpm2-abrmd" | grep -v "grep")
        modeArgs=(-T device)
        if [ -n "$abrmdActive" ]; then
            if [ -n "$TPM2_TOOLS_VER_3" ]; then
		modeArgs=(-T abrmd)
	    else
		modeArgs=()
	    fi
        fi
        ekCertSize=
        if [ -n "$TPM2_TOOLS_VER_3" ]; then
            ekCertSize=$(tpm2_nvlist "${modeArgs[@]}" | sed -n -e "/""$TPM2_EK_NV_INDEX""/,\$p" | sed -e '/^[ \r\n\t]*$/,$d' | grep "size" | sed 's/.*size.*://' | sed -e 's/^[[:space:]]*//' | sed -e 's/[[:space:]]$//')
            reader=tpm2-new
        else
            ekCertSize=$(tpm2_nvreadpublic "${modeArgs[@]}" 2> /dev/null | sed -n -e "/""$TPM2_EK_NV_INDEX""/,\$p" | sed -e '/^[ \r\n\t]*$/,$d' | grep "size" | sed 's/.*size.*://' | sed -e 's/^[[:space:]]*//' | sed -e 's/[[:space:]]$//')
            reader=tpm2-new-public
        fi
    else
        echo "Please install tpm2-tools" >&2
        exit 1
    fi
fi

read_ek_block() {
    local size=$1
    local offset=$2

    case "$reader" in
        tpm1)
            tpm_nvread "${TPM1_AUTH_SETTINGS[@]}" \
                -i "$TPM1_EK_NV_INDEX" -s "$size" -n "$offset" |
                sed -r 's/[0-9a-f]+ ([ 0-9a-f]{48}).*/\1/' |
                tr -d '[:space:]'
            ;;
        tpm2-old)
            tpm2_nvread "${resourceMgrArgs[@]}" "${TPM2_AUTH_SETTINGS[@]}" \
                -x "$TPM2_EK_NV_INDEX" -s "$size" -o "$offset" |
                sed -r -e 's/The size of data:[0-9]+//g' |
                xxd -r -p |
                xxd -p -c "$maxReadSize"
            ;;
        tpm2-new)
            tpm2_nvread "${modeArgs[@]}" "${TPM2_AUTH_SETTINGS[@]}" \
                -x "$TPM2_EK_NV_INDEX" |
                xxd -p
            ;;
        tpm2-new-public)
            tpm2_nvread "$TPM2_EK_NV_INDEX" "${modeArgs[@]}" -C o 2> /dev/null |
                xxd -p
            ;;
    esac
}

if [ -z "$ekCertSize" ]; then
    echo "The size found at the given NV index was 0 bytes." >&2
    echo "1) Check the index given was accurate ("$TPM2_EK_NV_INDEX") and" >&2
    echo "2) that the auth parameters are right." >&2
    exit 1
fi

EK_CERT_HEX=
if [ -z "$nvBufferedRead" ]; then 
    EK_CERT_HEX=$(read_ek_block 0 0)  # Unbuffered read of the entire index from offset 0
else
    # Read maxByteSize at a time until the whole block is read
    sizeToRead=$maxReadSize
    offset=0
    while [ $offset -lt  $ekCertSize ]; 
    do
        if (($offset + $maxReadSize > $ekCertSize)); then
            sizeToRead=$(($ekCertSize - $offset))
        else
            sizeToRead=$maxReadSize
        fi

        blockRead=$(read_ek_block "$sizeToRead" "$offset")
        # Concatenate each block together
        EK_CERT_HEX="$EK_CERT_HEX""$blockRead"

        offset=$(($offset + $sizeToRead))
    done
fi

if [ -z "$EK_CERT_HEX" ]; then
    echo "No data was read." >&2
    exit 1
fi

# Erase padding outside the certificate. The certificate is the first DER SEQUENCE with a two-byte length
# (30 82 LL LL) that starts on a byte boundary; its total size is that length plus the four header bytes.
EC_HEX=$(printf "%s" "$EK_CERT_HEX" | tr -d '[:space:]' | tr '[:upper:]' '[:lower:]')
EC_HEX_START=$(printf "%s" "$EC_HEX" | awk '{ for (i = 1; i + 7 <= length($0); i += 2) if (substr($0, i, 4) == "3082") { print i; exit } }')
if [ -z "$EC_HEX_START" ]; then
    echo "Data did not contain an EK certificate." >&2
    exit 1
fi
EC_HEX=${EC_HEX:$((EC_HEX_START - 1))}
EC_LENGTH=$(( (16#${EC_HEX:4:4} + 4) * 2 )) # Certificate size in hex digits
if [ ${#EC_HEX} -lt "$EC_LENGTH" ]; then
    echo "The EK certificate is truncated: expected $((EC_LENGTH / 2)) bytes, read $((${#EC_HEX} / 2))." >&2
    exit 1
fi

printf "%s" "${EC_HEX:0:$EC_LENGTH}" | xxd -r -p  # User can convert to PEM/whatever else

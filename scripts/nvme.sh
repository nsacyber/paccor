#!/bin/bash
# Gather descriptors for NVMe devices
nvmeParse () {
    nvmeDevices=()
    local path
    while IFS= read -r path; do
        [ -e "$path" ] || continue
        # Local controllers only: one reached over a fabric (rdma, tcp, fc, loop) is not a platform component.
        # Without the transport attribute, the controller is kept.
        if [ -r "$path/transport" ] && [ "$(cat "$path/transport")" != "pcie" ]; then
            continue
        fi
        nvmeDevices+=("/dev/$(basename "$path")")
    done < <(printf "%s\n" /sys/class/nvme/nvme[0-9]* | sort -V)
}
nvmeNumDevices () {
    printf "%s" "${#nvmeDevices[@]}"
}
nvmeJsonField () {
    local field="${1}"
    shift
    local out
    out=$(tcgRun nvme "$@" -o json) || return 1
    if ! printf "%s" "$out" | jq -r --arg field "$field" '.[$field] // empty | tostring'; then
        tcgFail "nvme $* -o json printed output that is not JSON"
        return 1
    fi
}
nvmeGetModelNumberForDevice () {
    nvmeJsonField mn id-ctrl "${nvmeDevices[${1}]}"
}
nvmeGetSerialNumberForDevice () {
    nvmeJsonField sn id-ctrl "${nvmeDevices[${1}]}"
}
nvmeGetEuiForDevice () {
    nvmeJsonField eui64 id-ns "${nvmeDevices[${1}]}n1"
}
nvmeGetNguidForDevice () {
    nvmeJsonField nguid id-ns "${nvmeDevices[${1}]}n1"
}

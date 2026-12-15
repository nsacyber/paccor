#!/bin/bash
# Gather descriptors for NVMe devices
nvmeParse () {
    nvmeDevices=()
    local str controllers path
    str=$(tcgRun nvme list -o json -v) || return 1
    if ! controllers=$(printf "%s" "$str" | jq -r '.Devices[]?.Subsystems[]?.Controllers[]?.Controller // empty'); then
        tcgFail "nvme list -o json -v printed output that is not JSON"
        return 1
    fi
    for path in $controllers; do
        nvmeDevices+=("/dev/$path")
    done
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

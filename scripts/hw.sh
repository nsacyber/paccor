#!/bin/bash
# Read into JSON instead of into bash variables.
lshwParse () {
    type="${1}"
    busitems=()
    local raw nodes
    raw=$(tcgRun lshw -c "$type" -numeric -json) || return 1
    if ! nodes=$(lshwJsonNodes "$raw"); then
        tcgFail "lshw -c $type -numeric -json printed output that is not JSON"
        return 1
    fi
    local items
    if ! items=$(printf "%s" "$nodes" | jq -c --arg type "$type" '
            select((.id // "") | tostring | test("^" + $type + "(:[0-9A-Fa-f]*)?$")) | select(.businfo != null)'); then
        tcgFail "lshw -c $type -numeric -json printed a node that could not be read"
        return 1
    fi
    if [ -n "$items" ]; then
        mapfile -t busitems <<< "$items"
    fi
}
lshwJsonNodes () {
    local raw="${1}"
    # lshw can or might not return items in an array, separated by commas or not at all
    printf "[%s]" "$raw" | jq -c 'flatten(1) | .[]' 2> /dev/null \
        || printf "%s" "$raw" | jq -cs 'flatten(1) | .[]' 2> /dev/null
}
lshwDisk () {
    lshwParse "disk"
}
lshwDisplay () {
    lshwParse "display"
}
lshwNetwork () {
    lshwParse "network"
}
lshwNumBusItems () {
    printf "%s" "${#busitems[@]}"
}
lshwBusItemValue () {
    printf "%s" "${busitems[${1}]}" | jq -r "${2}"
}
lshwGetVendorIDFromBusItem () {
    lshwBusItemValue "${1}" '(.vendor // "") | capture("\\[(?<id>[0-9A-Fa-f]{1,4})\\]$").id | ("0000" + .)[-4:]'
}
lshwGetProductIDFromBusItem () {
    lshwBusItemValue "${1}" '(.product // "") | capture("\\[[0-9A-Fa-f]{1,4}:(?<id>[0-9A-Fa-f]{1,4})\\]$").id | ("0000" + .)[-4:]'
}
lshwGetVersionFromBusItem () {
    lshwBusItemValue "${1}" '.version // empty | tostring'
}
lshwGetSerialFromBusItem () {
    lshwBusItemValue "${1}" '.serial // empty | tostring'
}
lshwGetLogicalNameFromBusItem () {
    # Just gets the first if several are returned.
    lshwBusItemValue "${1}" '.logicalname // empty | if type == "array" then .[0] // empty else . end | tostring'
}
lshwGetVendorNameFromBusItem () {
    lshwBusItemValue "${1}" '.vendor // empty | tostring | sub("\\s*\\[[0-9A-Fa-f:]*\\]$"; "")'
}
lshwGetProductNameFromBusItem () {
    lshwBusItemValue "${1}" '.product // empty | tostring | sub("\\s*\\[[0-9A-Fa-f:]*\\]$"; "")'
}
# Print 1 if the bus item has an lshw capability.
lshwBusItemHasCap () {
    if [ "$(printf "%s" "${busitems[${1}]}" | jq -r --arg cap "${2}" '(.capabilities // {}) | has($cap)' 2> /dev/null)" = "true" ]; then
        printf "1"
    fi
}
lshwBusItemBluetoothCap () {
    lshwBusItemHasCap "${1}" "bluetooth"
}
lshwBusItemEthernetCap () {
    lshwBusItemHasCap "${1}" "ethernet"
}
lshwBusItemWirelessCap () {
    lshwBusItemHasCap "${1}" "wireless"
}
ethtoolPermAddr () {
    local iface="${1}" out
    # A NIC without an interface name (no driver bound) has no permanent address to read.
    if [ -z "${iface// }" ]; then
        return 0
    fi
    out=$(tcgRun ethtool -P "$iface") || return 1
    printf "%s" "$out" | sed -E -n 's/^Permanent address: ([0-9A-Fa-f:]+)$/\1/p'
}
standardizeMACAddr () {
    mac=$(printf "%s" "${1}" | tr -d "[[:space:]]:-" | awk '{ print toupper($0) }')
    printf "%s" "$mac"
}

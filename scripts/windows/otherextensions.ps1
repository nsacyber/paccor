param(
    [parameter(Mandatory=$true)]
    [ValidateNotNull()]
    [string]$filename
)

### User customizable values
#### Certificate Policies is a mandatory extension.  To add additional policies, more variables must be created and referenced below.
$certPolicyOid1="1.2.3" # Replace with a real Certificate Policy OID
$certPolicyQualifierCPS1=""
$certPolicyQualifierUserNotice1="TCG Trusted Platform Endorsement" # Don't change this value.
#### Authority Information Access is an optional extension. To add additional access methods, more variables must be created and referenced below.
$authorityInfoAccessMethod1="" # valid options are OCSP or CAISSUERS
$authorityInfoAccessLocation1=""  # DN
#### CRL Distribution is an optional extension.  Leave any blank to omit the extension.
$crlType="" # valid options are 0 or 1
$crlName="" # DN
$crlReasonFlags="" # valid options are integers 0 thru 16
$crlIssuer="" # CRL issuer DN
#### Targeting Information is an optional extension.  Leave the targetFile variable blank to omit the extension.
$targetFile="" # provide comma separated file paths to EK certificates

### The logic below can be changed by advanced users.
#### SHA-256 was assumed to be acceptable for each of the hashAlg choices for URI References
#### 2.16.840.1.101.3.4.2.1 is the oid for SHA-256. see https://tools.ietf.org/html/rfc5754 for other common hash algorithm IDs 

### JSON Structure Keywords
$JSON_CERTIFICATEPOLICIES="CERTIFICATEPOLICIES"
$JSON_POLICYIDENTIFIER="POLICYIDENTIFIER"
$JSON_POLICYQUALIFIERS="POLICYQUALIFIERS"
$JSON_POLICYQUALIFIERID="POLICYQUALIFIERID"
$JSON_QUALIFIER="QUALIFIER"
$JSON_CPS="CPS"
$JSON_USERNOTICE="USERNOTICE"
$JSON_AUTHORITYINFOACCESS="AUTHORITYINFOACCESS"
$JSON_ACCESSMETHOD="ACCESSMETHOD"
$JSON_ACCESSLOCATION="ACCESSLOCATION"
$JSON_OCSP="OCSP"
$JSON_CAISSUERS="CAISSUERS"
$JSON_CRLDISTRIBUTION="CRLDISTRIBUTION"
$JSON_DISTRIBUTIONNAME="DISTRIBUTIONNAME"
$JSON_TYPE="TYPE"
$JSON_NAME="NAME"
$JSON_REASON="REASON"
$JSON_ISSUER="ISSUER"
$JSON_TARGETINGINFORMATION="TARGETINGINFORMATION"
$JSON_FILE="FILE"

### JSON Structure Format
$JSON_OTHER_EXTENSIONS_TEMPLATE="{{
    {0}
}}"
$JSON_CERTIFICATE_POLICIES_TEMPLATE="
    `"$JSON_CERTIFICATEPOLICIES`": [
        {0}
    ]"
$JSON_POLICY_IDENTIFIER_TEMPLATE="{{
            `"$JSON_POLICYIDENTIFIER`": `"{0}`",
            `"$JSON_POLICYQUALIFIERS`": [
                {1}
            ]
        }}"
$JSON_POLICY_QUALIFIER_TEMPLATE="{{
                    `"$JSON_POLICYQUALIFIERID`": `"{0}`",
                    `"$JSON_QUALIFIER`": `"{1}`"
                }}"
$JSON_AUTHORITY_INFO_ACCESS_TEMPLATE="
    `"$JSON_AUTHORITYINFOACCESS`": [
        {0}
    ]"
$JSON_AUTH_ACCESS_TEMPLATE="{{
            `"$JSON_ACCESSMETHOD`": `"{0}`",
            `"$JSON_ACCESSLOCATION`": `"{1}`"
        }}"
$JSON_CRL_DISTRIBUTION_TEMPLATE="
    `"$JSON_CRLDISTRIBUTION`": {{
        `"$JSON_DISTRIBUTIONNAME`": {{
            `"$JSON_TYPE`": `"{0}`",
            `"$JSON_NAME`": `"{1}`"
        }},
        `"$JSON_REASON`": `"{2}`",
        `"$JSON_ISSUER`": `"{3}`"
    }}"
$JSON_TARGETING_INFORMATION_TEMPLATE="
    `"$JSON_TARGETINGINFORMATION`": [{0}
    ]"
$JSON_TARGETING_INFORMATION_FILE_TEMPLATE="
        {{ `"$JSON_FILE`": {0}}}" # {0} is not in quotes because the files will be escaped for JSON by powershell

### JSON Constructor Aides
function jsonInner ([AllowEmptyString()][string] $value) {
    # Escape a configured value for use inside a JSON string literal, so a quote or backslash cannot change the structure.
    $sb = New-Object System.Text.StringBuilder
    foreach ($ch in $value.ToCharArray()) {
        if ($ch -eq [char]'"') { [void]$sb.Append('\"') }
        elseif ($ch -eq [char]'\') { [void]$sb.Append('\\') }
        elseif ([int]$ch -lt 0x20) { [void]$sb.Append(('\u{0:x4}' -f [int]$ch)) }
        else { [void]$sb.Append($ch) }
    }
    return $sb.ToString()
}
function toCSV() {
    if ($args.Length -ne 0) {
	        $value = @()
	        for ($i = 0; $i -lt $args[0].Length; $i++) {
	            $item = $args[0][$i]

	            if ($null -ne $item -and "$item" -ne "") {
	                $value += $item
	            }
	        }
	        echo ($value -join ",")
    }
}
function jsonCertificatePolicies() {
    echo ("$JSON_CERTIFICATE_POLICIES_TEMPLATE" -f "$(toCSV($args))")
}
function jsonPolicyIdentifier() {
    echo ("$JSON_POLICY_IDENTIFIER_TEMPLATE" -f (jsonInner "$($args[0])"),"$($args[1])")
}
function jsonPolicyQualifierCPS() {
    echo ("$JSON_POLICY_QUALIFIER_TEMPLATE" -f "$JSON_CPS",(jsonInner "$($args[0])"))
}
function jsonPolicyQualifierUserNotice() {
    echo ("$JSON_POLICY_QUALIFIER_TEMPLATE" -f "$JSON_USERNOTICE",(jsonInner "$($args[0])"))
}
function jsonAuthInfoAccess() {
    echo ("$JSON_AUTHORITY_INFO_ACCESS_TEMPLATE" -f "$(toCSV($args))")
}
function jsonAuthInfoAccessElement() {
    echo ("$JSON_AUTH_ACCESS_TEMPLATE" -f (jsonInner "$($args[0])"),(jsonInner "$($args[1])"))
}
function jsonCRLDist() {
    echo ("$JSON_CRL_DISTRIBUTION_TEMPLATE" -f (jsonInner "$crlType"),(jsonInner "$crlName"),(jsonInner "$crlReasonFlags"),(jsonInner "$crlIssuer"))
}
function jsonTargetingInformation() {
    $targetInfo= @()
    $targetFileSplit="$targetFile".Split(",")
    for ($i = 0; $i -lt $targetFileSplit.Count ; $i++) {
        $escaped=($targetFileSplit[$i] | ConvertTo-Json)
        $formatted=("$JSON_TARGETING_INFORMATION_FILE_TEMPLATE" -f $escaped)
        $targetInfo+=$formatted
    }
    echo ("$JSON_TARGETING_INFORMATION_TEMPLATE" -f "$(toCSV($targetInfo))")
}

function jsonOtherExtensionsFile() {
    # work on making this script more intuitive
    $usernotice1=(jsonPolicyQualifierUserNotice "$certPolicyQualifierUserNotice1")
    $qualifier1="$usernotice1"
    if ($certPolicyQualifierCPS1) {
        $cps1=(jsonPolicyQualifierCPS "$certPolicyQualifierCPS1")
        $qualifier1+="," + "$cps1"
    }
    $policyId1=(jsonPolicyIdentifier "$certPolicyOid1" "$qualifier1")
    $certPolicies=(jsonCertificatePolicies "$policyId1")
    $tmpData="$certPolicies"

    if ($authorityInfoAccessMethod1 -and $authorityInfoAccessLocation1) {
        $access1=(jsonAuthInfoAccessElement "$authorityInfoAccessMethod1" "$authorityInfoAccessLocation1")
        $access=(jsonAuthInfoAccess "$access1")
        $tmpData+="," + "$access"
    }

    if ($crlType -and $crlName -and $crlReasonFlags -and $crlIssuer) {
        $crlDist=(jsonCRLDist)
        $tmpData+="," + "$crlDist"
    }

    if ($targetFile) {
        $targets=(jsonTargetingInformation)
        $tmpData+="," + "$targets"
    }

    echo ("$JSON_OTHER_EXTENSIONS_TEMPLATE" -f "$tmpData")
}


### Put it all together
$finalData=(jsonOtherExtensionsFile)

[IO.File]::WriteAllText($filename, "$finalData")

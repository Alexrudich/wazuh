# Copyright (C) Wazuh Inc.
#
# This program is free software; you can redistribute it
# and/or modify it under the terms of the GNU General Public
# License (version 2) as published by the FSF - Free Software
# Foundation.

# Drives the TLS gate of do_upgrade.ps1: the <ssl> resolution and the verdict for each
# <verification_mode>, from where the script reads <ssl> up to where it installs a delivered CA.
# That block is cut out of the real script and run against a throwaway install directory, with
# stubs for the config reader, the trust store probe and abort_upgrade, so no manager, MSI or
# Windows host is needed. Runs on any PowerShell 7 (pwsh), Linux included.
#
#   pwsh -NoProfile -File test_do_upgrade_gate.ps1

$target = Join-Path $PSScriptRoot "../do_upgrade.ps1"
$source = Get-Content -Raw $target
$start = $source.IndexOf('$ssl_verification_mode = get_conf_value "agent" "ssl" "verification_mode"')
$end = $source.IndexOf('# Installed only past the last gate that can abort')
if ($start -lt 0 -or $end -le $start) {
    Write-Output "FAIL - the gate block was not found in $target"
    exit 1
}
$gate = $source.Substring($start, $end - $start)

$script:checks = 0
$script:failures = 0

# $mode and $ca are what get_conf_value answers for <verification_mode> and
# <certificate_authorities> ($null: absent). $anchor and $marker create certs\root-ca.pem and
# certs\.anchor-committed. $probe is what the trust store probe answers. The case passes when the
# gate aborts (or not) as $abort says, the log matches $pattern and, with $no_probe, the store
# was never probed.
function Test-Gate($name, $mode, $ca, $anchor, $marker, $probe, $abort, $pattern, $no_probe) {
    $root = Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString())
    New-Item -ItemType Directory -Path (Join-Path $root "upgrade"), (Join-Path $root "certs") | Out-Null
    if ($anchor) { Set-Content -Path (Join-Path $root "certs/root-ca.pem") -Value "anchor" }
    if ($marker) { Set-Content -Path (Join-Path $root "certs/.anchor-committed") -Value "" }

    $global:stub_mode = $mode
    $global:stub_ca = $ca
    $global:stub_probe = $probe
    $global:stub_probed = $false
    $block = [ScriptBlock]::Create(@"
function get_conf_value(`$block, `$sub, `$tag) {
    if (`$tag -eq 'verification_mode') { return `$global:stub_mode }
    return `$global:stub_ca
}
function abort_upgrade(`$code) {
    write-output "ABORT `$code" >> .\upgrade\upgrade.log
    throw 'gate-aborted'
}
function probe_server_verified {
    `$global:stub_probed = `$true
    return `$global:stub_probe
}
`$wazuhDir = '$root\'
`$normalizedWazuhDir = '$root'
`$default_ca_file = Join-Path `$wazuhDir 'certs\root-ca.pem'
`$ca_validated = `$false
`$server_address = '192.0.2.10'
`$server_port = '1517'
`$server_endpoint = 'wazuh-manager'
$gate
"@)

    Push-Location $root
    $aborted = $false
    try {
        & $block
    } catch {
        if ($_.Exception.Message -ne 'gate-aborted') { throw }
        $aborted = $true
    }
    $log = ""
    if (Test-Path "./upgrade/upgrade.log") { $log = Get-Content -Raw "./upgrade/upgrade.log" }
    Pop-Location
    Remove-Item -Recurse -Force $root

    $script:checks++
    if ($aborted -eq $abort -and $log -match $pattern -and -not ($no_probe -and $global:stub_probed)) {
        Write-Output "ok   - $name"
    } else {
        $script:failures++
        Write-Output "FAIL - $name"
        Write-Output "--- aborted: $aborted, store probed: $($global:stub_probed), log ---"
        Write-Output $log
        Write-Output "---"
    }
}

# An unset <verification_mode> resolves as the agent resolves it: 'full' with an anchor, 'none'
# without one, and a refusal to start (4125) when the marker says the agent held an anchor.
Test-Gate "unset, no anchor: proceeds under 'none'" $null $null $false $false "not_verified" $false "resolves to 'none' and runs unverified, as the running agent does; proceeding" $true
Test-Gate "unset, no anchor: the hint names --certs-only" $null $null $false $false "not_verified" $false "mint a token on the master \(wazuh-manager-authd --create-enrollment-token --address 192\.0\.2\.10 --port 1517 --prefix wazuh-manager --no-credential\).*wazuh-agent-auth\.exe --token-file <file> --certs-only from [^ ]*[^\\] and start the agent" $true
Test-Gate "unset, marker but no anchor: aborts" $null $null $false $true "verified" $true "is unset and no trust anchor is present .* shows this agent held one" $true
Test-Gate "unset, anchor: 'full', the store is not probed" $null $null $true $false "not_verified" $false "A trust anchor will be in place" $true
Test-Gate "unset, marker and anchor: no abort" $null $null $true $true "not_verified" $false "A trust anchor will be in place" $true
Test-Gate "unset, <certificate_authorities> missing: 'certificate', aborts" $null "C:\missing\ca.pem" $false $false "verified" $true "'certificate' but <certificate_authorities> \('C:\\missing\\ca\.pem'\) is missing or unreadable" $true

# 'full' and 'certificate' use the anchor when no <certificate_authorities> is configured.
Test-Gate "explicit full, no CA, anchor: proceeds" "full" $null $true $false "not_verified" $false "A trust anchor will be in place" $true
Test-Gate "explicit certificate, no CA, anchor: proceeds" "certificate" $null $true $false "not_verified" $false "A trust anchor will be in place" $true
Test-Gate "explicit full, no CA, no anchor: aborts" "full" $null $false $false "verified" $true "'full' but no <certificate_authorities> is configured and no trust anchor is present" $true
Test-Gate "explicit full, CA missing: aborts even with an anchor" "full" "C:\missing\ca.pem" $true $false "verified" $true "'full' but <certificate_authorities> \('C:\\missing\\ca\.pem'\) is missing or unreadable" $true

# An explicit 'system' aborts only when the store was checked and does not verify the manager.
Test-Gate "explicit system, verified: proceeds" "system" $null $false $false "verified" $false "already verifies the manager's certificate" $false
Test-Gate "explicit system, not verified, no anchor: aborts" "system" $null $false $false "not_verified" $true "explicitly 'system' but the system trust store does not verify the manager's certificate at 192\.0\.2\.10:1517.*Import the manager's CA" $false
Test-Gate "explicit system, could not be checked, no anchor: proceeds" "system" $null $false $false "unknown" $false "explicitly 'system' and the system trust store could not be checked against the manager's certificate at 192\.0\.2\.10:1517 from this host.*proceeding" $false
Test-Gate "explicit system, not verified, anchor: proceeds on the anchor" "system" $null $true $false "not_verified" $false "does not verify the manager's certificate at 192\.0\.2\.10:1517, but a trust anchor is present" $false
Test-Gate "explicit system, could not be checked, anchor: proceeds on the anchor" "system" $null $true $false "unknown" $false "could not be checked against the manager's certificate at 192\.0\.2\.10:1517, but a trust anchor is present" $false
Test-Gate "explicit system with a CA: aborts before probing" "system" "C:\ca.pem" $false $false "verified" $true "is 'system' but <certificate_authorities> \('C:\\ca\.pem'\) is also set" $true

# Explicit 'none' is what the operator asked for, marker or not; malformed modes abort.
Test-Gate "explicit none, marker but no anchor: proceeds" "none" $null $false $true "verified" $false "No trust anchor is present" $true
Test-Gate "empty mode: aborts" "" $null $true $false "verified" $true "is present but empty" $true
Test-Gate "unknown mode: aborts" "Full" $null $true $false "verified" $true "'Full', which is not a value this agent recognizes" $true

Write-Output ""
Write-Output "$($script:checks) checks, $($script:failures) failed"
if ($script:failures -ne 0) { exit 1 }
exit 0

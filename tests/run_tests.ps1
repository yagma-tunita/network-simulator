$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

if (-not (Test-Path '.\ysn.exe')) {
    throw 'ysn.exe not found; run: powershell -ExecutionPolicy Bypass -File win\build.ps1'
}

$ErrorActionPreference = 'Continue'
$status = 0

foreach ($file in Get-ChildItem 'tests\*.txt') {
    $wantPath = [System.IO.Path]::ChangeExtension($file.FullName, '.want')
    if (-not (Test-Path $wantPath)) { continue }
        $want = (Get-Content -Raw $wantPath).TrimEnd()
        $out = (& .\ysn.exe -q $file.FullName 2>&1 | Out-String)
        $want = $want -replace "`r`n", "`n"
        $out = $out -replace "`r`n", "`n"
    if ($out.Contains($want) -and -not $out.Contains('fatal:')) {
        Write-Host "PASS  $($file.Name)"
    } else {
        Write-Host "FAIL  $($file.Name)  (want: $want)"
        Write-Host $out
        $status = 1
    }
}

$features = (& .\ysn.exe --features 2>&1 | Out-String)
if ($features -match 'lua') {
    foreach ($file in Get-ChildItem 'tests\*.lua' -ErrorAction SilentlyContinue) {
        $wantPath = [System.IO.Path]::ChangeExtension($file.FullName, '.want')
        if (-not (Test-Path $wantPath)) { continue }
        $want = (Get-Content -Raw $wantPath).TrimEnd()
    $out = (& .\ysn.exe -q $file.FullName 2>&1 | Out-String)
    $want = $want -replace "`r`n", "`n"
    $out = $out -replace "`r`n", "`n"
        if ($out.Contains($want) -and -not $out.Contains('fatal:')) {
            Write-Host "PASS  $($file.Name)"
        } else {
            Write-Host "FAIL  $($file.Name)  (want: $want)"
            Write-Host $out
            $status = 1
        }
    }
}

foreach ($file in Get-ChildItem 'examples\*' -Include *.txt, *.lua, *.yn) {
    & .\ysn.exe -q $file.FullName 2>&1 | Out-Null
    if ($LASTEXITCODE -eq 0) {
        Write-Host "PASS  example $($file.Name)"
    } else {
        Write-Host "FAIL  example $($file.Name)"
        $status = 1
    }
}

Remove-Item (Join-Path $root 'tests\netsim_test.pcap') -Force -ErrorAction SilentlyContinue
Remove-Item (Join-Path $root 'tests\netsim_tcp_test.pcap') -Force -ErrorAction SilentlyContinue
Remove-Item (Join-Path $root 'tests\netsim_saved.yn') -Force -ErrorAction SilentlyContinue
Remove-Item (Join-Path $root 'tests\netsim_ipv6_saved.yn') -Force -ErrorAction SilentlyContinue
Remove-Item (Join-Path $root 'tests\netsim_acl_saved.yn') -Force -ErrorAction SilentlyContinue
Remove-Item (Join-Path $root 'tests\netsim_acl6_saved.yn') -Force -ErrorAction SilentlyContinue
Remove-Item (Join-Path $root 'tests\netsim_nat_saved.yn') -Force -ErrorAction SilentlyContinue
Remove-Item (Join-Path $root 'tests\netsim_span_saved.yn') -Force -ErrorAction SilentlyContinue
Remove-Item (Join-Path $root 'tests\netsim_bgp_saved.yn') -Force -ErrorAction SilentlyContinue
Remove-Item (Join-Path $root 'tests\netsim_bgp_filter_saved.yn') -Force -ErrorAction SilentlyContinue
Remove-Item (Join-Path $root 'tests\netsim_bgp_asf_saved.yn') -Force -ErrorAction SilentlyContinue
Remove-Item (Join-Path $root 'tests\netsim_bgp_prepend_saved.yn') -Force -ErrorAction SilentlyContinue
Remove-Item (Join-Path $root 'tests\netsim_bgp_comm_saved.yn') -Force -ErrorAction SilentlyContinue
Remove-Item (Join-Path $root 'tests\netsim_bgp_max_saved.yn') -Force -ErrorAction SilentlyContinue
Remove-Item (Join-Path $root 'tests\netsim_lldp_saved.yn') -Force -ErrorAction SilentlyContinue
Remove-Item (Join-Path $root 'tests\netsim_bgp_rr_saved.yn') -Force -ErrorAction SilentlyContinue
Remove-Item (Join-Path $root 'tests\netsim_vrrp_saved.yn') -Force -ErrorAction SilentlyContinue
Remove-Item (Join-Path $root 'tests\netsim_portsec_saved.yn') -Force -ErrorAction SilentlyContinue
Remove-Item (Join-Path $root 'tests\netsim_lacp_saved.yn') -Force -ErrorAction SilentlyContinue
Remove-Item (Join-Path $root 'tests\netsim_stpguard_saved.yn') -Force -ErrorAction SilentlyContinue
Remove-Item (Join-Path $root 'tests\netsim_slaac_saved.yn') -Force -ErrorAction SilentlyContinue
Remove-Item (Join-Path $root 'tests\netsim_bgp_comm_saved2.yn') -Force -ErrorAction SilentlyContinue
Remove-Item (Join-Path $root 'tests\netsim_bgp_rt_saved.yn') -Force -ErrorAction SilentlyContinue
Remove-Item (Join-Path $root 'tests\netsim_pbr_saved.yn') -Force -ErrorAction SilentlyContinue
Remove-Item (Join-Path $root 'tests\netsim_igmp_saved.yn') -Force -ErrorAction SilentlyContinue
Remove-Item (Join-Path $root 'tests\netsim_snmp_saved.yn') -Force -ErrorAction SilentlyContinue
Remove-Item (Join-Path $root 'tests\netsim_snmp_v2_saved.yn') -Force -ErrorAction SilentlyContinue
Remove-Item (Join-Path $root 'tests\netsim_snmp_v3_saved.yn') -Force -ErrorAction SilentlyContinue
Remove-Item (Join-Path $root 'tests\netsim_snmp_v3_priv_saved.yn') -Force -ErrorAction SilentlyContinue
Remove-Item (Join-Path $root 'tests\netsim_qos_saved.yn') -Force -ErrorAction SilentlyContinue
Remove-Item (Join-Path $root 'tests\netsim_qospol_saved.yn') -Force -ErrorAction SilentlyContinue
Remove-Item (Join-Path $root 'tests\netsim_qosrem_saved.yn') -Force -ErrorAction SilentlyContinue
Remove-Item (Join-Path $root 'tests\netsim_dhcp6_saved.yn') -Force -ErrorAction SilentlyContinue
Remove-Item (Join-Path $root 'tests\netsim_dhcp6pd_saved.yn') -Force -ErrorAction SilentlyContinue
Remove-Item (Join-Path $root 'tests\netsim_bgp_agg_saved.yn') -Force -ErrorAction SilentlyContinue
Remove-Item (Join-Path $root 'tests\netsim_mroute_saved.yn') -Force -ErrorAction SilentlyContinue
Remove-Item (Join-Path $root 'tests\netsim_vrf_saved.yn') -Force -ErrorAction SilentlyContinue
Remove-Item (Join-Path $root 'tests\ospf6_saved.yn') -Force -ErrorAction SilentlyContinue
Remove-Item (Join-Path $root 'tests\netsim_ospf6_ipsec_saved.yn') -Force -ErrorAction SilentlyContinue
Remove-Item (Join-Path $root 'tests\bgp6_saved.yn') -Force -ErrorAction SilentlyContinue
Remove-Item (Join-Path $root 'tests\netsim_mroute6_saved.yn') -Force -ErrorAction SilentlyContinue
Remove-Item (Join-Path $root 'tests\netsim_pim_sm_saved.yn') -Force -ErrorAction SilentlyContinue
Remove-Item (Join-Path $root 'tests\netsim_pim6_sm_saved.yn') -Force -ErrorAction SilentlyContinue
Remove-Item (Join-Path $root 'tests\netsim_hw_saved.yn') -Force -ErrorAction SilentlyContinue
exit $status

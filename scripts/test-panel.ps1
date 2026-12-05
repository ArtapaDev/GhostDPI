# Tests the panel's measuring choice, the manual preset and the dictionary formatting without
# admin rights, without starting the engine and without touching the installed service.
# Run: powershell -ExecutionPolicy Bypass -File scripts\test-panel.ps1
param([string]$Panel = (Join-Path $PSScriptRoot '..\app\panel.ps1'))
$ErrorActionPreference = 'Stop'

$text = [IO.File]::ReadAllText($Panel, [Text.Encoding]::UTF8)
$cut = $text.IndexOf('# ---------------------------------------------------------------- entry point')
if ($cut -lt 0) { throw 'entry point marker not found' }
. ([scriptblock]::Create($text.Substring(0, $cut)))
$ErrorActionPreference = 'Stop'
# The repository's dictionary, not the installed one (Initialize-Language falls back to it).
$ScriptDir = Split-Path -Parent $Panel
$RootDir = Split-Path -Parent $ScriptDir
$script:LangDict = $null
Initialize-Language 'en'
if (-not $script:LangDict.en.PSObject.Properties['strat_manual']) { throw "wrong dictionary loaded" }
# A hosts file of the test's own, empty until a check fills it.
$HostsFile = Join-Path $env:TEMP ("ghostdpi-test-hosts-{0}" -f [guid]::NewGuid())
Set-Content -LiteralPath $HostsFile -Value '' -Encoding ASCII

$script:fails = 0
function Check([string]$Name, $Actual, $Expected) {
    if ("$Actual" -eq "$Expected") { Write-Host "PASS  $Name" -ForegroundColor Green }
    else { Write-Host "FAIL  $Name  (got '$Actual', want '$Expected')" -ForegroundColor Red; $script:fails++ }
}

# ---- mocks: no engine, no network
$script:CurrentArgs = ''
$script:Plan = @{}
$script:DefaultFail = @()
$script:Tried = New-Object System.Collections.Generic.List[string]
$script:TriedTimeouts = New-Object System.Collections.Generic.List[int]
function Start-Process { param($FilePath, $WorkingDirectory, $WindowStyle, [switch]$PassThru, $ArgumentList)
    $script:CurrentArgs = "$ArgumentList"; $script:Tried.Add($script:CurrentArgs)
    return [pscustomobject]@{ HasExited = $false; Id = 0 } }
function Start-Sleep { param($Milliseconds) }
function Clear-DnsClientCache { param($ErrorAction) }
function Stop-Process { param($Id, [switch]$Force, $ErrorAction) }
function Wait-Until { param($Condition, $TimeoutMs) return $true }
function Initialize-Probe { }
function Write-Progress-Line([string]$Text) { }
function Clear-Progress-Line { }
function Write-Ok([string]$Text) { }
function Get-PlanFail([string]$Key) {
    if ($script:Plan.ContainsKey($Key)) { return $script:Plan[$Key] }
    return $script:DefaultFail
}
function Invoke-Probe([string[]]$Hosts, [string[]]$Ips = $null, [int]$TimeoutMs = 0) {
    if ($Ips) { return @($Hosts | ForEach-Object { [pscustomobject]@{ Host = $_; Tls = $true } }) }
    $script:TriedTimeouts.Add($TimeoutMs)
    # With an exclude file the engine leaves those sites alone: they do as they did under Direct.
    $key = $script:CurrentArgs; $spared = @()
    if ($key -match '^(.*?)\s*--exclude-file\s+"?([^"]+)"?$') { $key = $Matches[1]; $spared = @(Get-Content -LiteralPath $Matches[2]) }
    $fail = Get-PlanFail $key
    $directFail = Get-PlanFail '--no-tls --no-http'
    return @($Hosts | ForEach-Object {
        $h = $_
        $alone = @($spared | Where-Object { $_ -and ($h -eq $_ -or $h.EndsWith(".$_")) }).Count -gt 0
        $f = if ($alone) { $directFail } else { $fail }
        [pscustomobject]@{ Host = $h; Tls = -not ($f -contains $h) }
    })
}

$priority = @('discord.com', 'gateway.discord.gg', 'cdn.discordapp.com', 'www.roblox.com', 'tr.rbxcdn.com')
$cdn = 'tr.rbxcdn.com'
$controls = @('www.cloudflare.com', 'www.google.com')
$direct = '--no-tls --no-http'
$balanced = '--fake-badsum --fake-badseq --fake-ttl 5'
$light = '--fake-ttl 5'
$strong = '--split-sni --fake-badsum --fake-badseq --fake-repeat 2'

function New-TestState([int]$Strategy = 0, [string[]]$Sites = @()) {
    return [pscustomobject]@{ strategy = $Strategy; ttl = 0; dns = $true; dnsProfile = 'cloudflare'; quic = $true
                              listMode = 'all'; exclude = @(); include = @(); sites = $Sites; manualStrategy = $false }
}
function Run([hashtable]$Plan, [string[]]$DefaultFail, $State) {
    $script:Plan = $Plan; $script:DefaultFail = $DefaultFail; $script:Tried.Clear(); $script:TriedTimeouts.Clear()
    return Find-WorkingStrategy $State
}
Initialize-Language 'en'

# 1. No preset opens all, and nothing opens untouched: Light opens the most, so it is installed.
$r = Run @{ $light = @($cdn); $balanced = @($cdn, 'gateway.discord.gg') } $priority (New-TestState 2)
Check 'nothing opens all' $r.Index -1
Check 'Light opens more built-in sites, so it is installed' "$($r.Safe)/$($r.SafeTtl)/$(@($r.Spare).Count)" '1/0/0'
Check 'every preset and 12 TTL runs tried' $script:Tried.Count 20
Check 'Direct gets 3000 ms timeout; other presets get 2000 ms' "$($script:TriedTimeouts[0])/$($script:TriedTimeouts[1])" '3000/2000'

# 2. A tie: Balanced keeps it, even after the saved preset (Strong) and Direct.
$r = Run @{ $light = @($cdn); $balanced = @($cdn); $strong = @($cdn) } $priority (New-TestState 2)
Check 'tie: Balanced wins' "$($r.Safe)/$($r.SafeTtl)" '0/0'

# 3. Light with TTL 8 opens everything: installed at once with its TTL.
$r = Run @{ $light = @($cdn); '--fake-ttl 8' = @() } $priority (New-TestState 0)
Check 'Light TTL 8 opens all' "$($r.Index)/$($r.Ttl)" '1/8'
Check 'the first TTL run is Short TTL with TTL 4' $script:Tried[8] '--split 0 --fake-ttl 4'
Check 'Short TTL is not measured twice at its own TTL 3' @($script:Tried | Where-Object { $_ -eq '--split 0 --fake-ttl 3' }).Count 1

# Turk Telekom (2026-11-30): four built-in sites are blocked, the image server is not, and the
# presets that split the request break it.
$tt = @{ $direct = @('discord.com', 'gateway.discord.gg', 'cdn.discordapp.com', 'www.roblox.com') }

# 3a. Short TTL with TTL 4 (a decoy, then the request whole) opens everything: found first.
$plan = $tt.Clone(); $plan['--split 0 --fake-ttl 4'] = @()
$r = Run $plan @($cdn) (New-TestState 0)
Check 'TT: Short TTL with TTL 4 opens all' "$($r.Index)/$($r.Ttl)/$(@($r.Spare).Count)" '6/4/0'
Check 'TT: found on the 9th run' $script:Tried.Count 9

# 3b. Nothing opens all: the image server, open untouched, is left alone and the preset passes.
$r = Run $tt.Clone() @($cdn) (New-TestState 0)
Check 'TT: Balanced with the image server left alone' "$($r.Index)/$($r.Ttl)/$($r.Spare -join ',')" '0/0/rbxcdn.com'
Check 'TT: one more run with the exclude file' ($script:Tried[-1] -like '--fake-badsum --fake-badseq --fake-ttl 5 --exclude-file *') True
Check 'TT: 20 runs and the one with the exclude file' $script:Tried.Count 21

# 3c. A site that fails untouched too (blocked) is never left alone.
$plan = $tt.Clone(); $plan[$direct] = $priority
$r = Run $plan @($cdn) (New-TestState 0)
Check 'blocked site: not left alone' "$($r.Index)/$($r.Safe)/$(@($r.Spare).Count)" '-1/0/0'

# 4. Nothing blocked: Direct, as before.
$r = Run @{} @() (New-TestState 0)
Check 'nothing blocked: Direct' $r.Index 7
Check 'nothing blocked: one run' $script:Tried.Count 1

# 5. Built-in sites before the user's own sites.
$st = New-TestState 0 @('example.org')
$r = Run @{ $strong = @('example.org'); $light = @($cdn); $balanced = @($cdn, 'example.org') } ($priority + 'example.org') $st
Check 'priority: Strong opens every built-in site' "$($r.Safe)/$($r.SafeTtl)" '2/0'

# 6. Direct ties with Balanced: Balanced, the default.
$r = Run @{} @($cdn) (New-TestState 0)
Check 'Direct ties: Balanced' "$($r.Safe)/$($r.SafeTtl)" '0/0'

# 7. A preset that breaks the internet never wins.
$r = Run @{ $strong = $controls; $light = @($cdn) } $priority (New-TestState 0)
Check 'no internet: never chosen' "$($r.Safe)/$($r.SafeTtl)" '1/0'

# 8. A Light TTL that only opens more than the rest (no full pass) is the fallback with its TTL.
$r = Run @{ $light = @($cdn, 'gateway.discord.gg'); '--fake-ttl 6' = @($cdn) } $priority (New-TestState 0)
Check 'fallback keeps its TTL' "$($r.Safe)/$($r.SafeTtl)" '1/6'

# ---- the hosts file: pinned names are read, and measuring leaves them out
Set-Content -LiteralPath $HostsFile -Encoding ASCII -Value @(
    '# a comment', '127.0.0.1 localhost', '18.65.0.15 tr.rbxcdn.com t0.rbxcdn.com  # an old fix',
    '1.2.3.4 TR.RBXCDN.COM', '0.0.0.0 discord.com.')
$pins = @(Get-HostsPins @('tr.rbxcdn.com', 'discord.com', 'www.roblox.com'))
Check 'hosts: pinned names read, the first line wins' (($pins | ForEach-Object { "$($_.Name)=$($_.Ip)" }) -join ',') 'tr.rbxcdn.com=18.65.0.15,discord.com=0.0.0.0'
Set-Content -LiteralPath $HostsFile -Encoding ASCII -Value '18.65.0.15 tr.rbxcdn.com'
$r = Run $tt.Clone() @($cdn) (New-TestState 0)
Check 'hosts: the pinned image server is left out, so Balanced opens all' "$($r.Index)/$($r.Ttl)/$($script:Tried.Count)" '0/0/2'
Set-Content -LiteralPath $HostsFile -Value '' -Encoding ASCII

# ---- what the engine leaves alone
$st = New-TestState 1; $st | Add-Member autoExclude @('rbxcdn.com')
Check 'all mode: measured sites left alone' ((Get-ExcludeList $st) -join ',') 'rbxcdn.com'
Check 'all mode: engine gets the exclude file' ((Get-EngineArgs 1 $st -DataDir 'C:\d') -like '*--exclude-file C:\d\exclude.txt') True
$st.listMode = 'exclude'; $st.exclude = @('bank.example')
Check 'exclude mode: the user list and the measured sites' ((Get-ExcludeList $st) -join ',') 'bank.example,rbxcdn.com'
$st.listMode = 'include'; $st.include = @('discord.com')
Check 'include mode: only the include list' "$(@(Get-ExcludeList $st).Count) $((Get-EngineArgs 1 $st -DataDir 'C:\d') -like '*--include-file*' -and (Get-EngineArgs 1 $st -DataDir 'C:\d') -notlike '*--exclude-file*')" '0 True'
Check 'a state without the field adds no list' ((Get-EngineArgs 1 (New-TestState 1) -DataDir 'C:\d') -like '*-file*') False

# ---- manual preset: Install / Repair keeps it and does not measure
$script:Installed = $null
$handState = [pscustomobject]@{ version = '1.5.0'; lang = 'en'; strategy = 2; manualStrategy = $true; ttl = 0; dns = $true
                             dnsProfile = 'cloudflare'; quic = $true; listMode = 'all'; exclude = @(); include = @()
                             sites = @(); autoExclude = @(); consent = 'install' }
function Get-State { return $handState }
function Find-WorkingStrategy($State) { throw 'measured a hand-picked preset' }
function Stop-Engine { }
function Remove-LegacySetup { }
function Copy-Engine { }
function Sync-HostlistFiles($State, [string]$DataDir) { }
function Install-EngineService([string]$EngineArgs) { $script:Installed = $EngineArgs }
function Save-State($State, [string]$Path = $null) { $script:Saved = $State }
function Remove-OldEngineFiles { }
function Show-AccessSummary($Results, [switch]$Manual) {
    $script:SummaryManual = [bool]$Manual; $script:SummaryHosts = @($Results | ForEach-Object { $_.Host }) }
function Read-YesNo([string]$Question) { return $false }
function Write-Step([string]$Text) { $script:Steps += @($Text) }
function Write-Info([string]$Text) { $script:Infos += @($Text) }
function Write-Bad([string]$Text) { Write-Host "  bad: $Text" }
function Restore-PreviousService { }
$script:NetOptCalls = New-Object System.Collections.Generic.List[string]
function Invoke-NetworkOptimize($State, [switch]$OnlyDoh, [switch]$SkipDoh) {
    if ($OnlyDoh) { $script:NetOptCalls.Add('OnlyDoh'); return $false }
    if ($SkipDoh) { $script:NetOptCalls.Add('SkipDoh') }
    else { $script:NetOptCalls.Add('All') }
}
$script:Steps = @(); $script:Infos = @()
Invoke-Install *> $null
Check 'manual: kept, not measured' ($script:Installed -like '--split-sni --fake-badsum --fake-badseq --fake-repeat 2*') True
Check 'manual: step says so' ($script:Steps -contains (T 'inst_step2_manual' @('Strong'))) True
Check 'manual: tells how to measure again' ($script:Infos -contains (T 'inst_info_manual')) True
Check 'manual: still manual after repair' $script:Saved.manualStrategy True
Check 'manual: a failed check points to Automatic, not [1]' $script:SummaryManual True
Check 'manual: the failure text names Automatic' ((T 'acc_bad_manual' @(5, 5)) -like '*[0]*') True
Check 'install: DoH check runs before install, NIC optimization after' ($script:NetOptCalls -join ',') 'OnlyDoh,SkipDoh'

# ---- automatic: a partial result names the preset with its TTL and installs both
$handState.manualStrategy = $false
function Find-WorkingStrategy($State) { return [pscustomobject]@{ Index = -1; Safe = 1; Ttl = 0; SafeTtl = 7 } }
function Write-Warn([string]$Text) { $script:Warned = $Text }
Invoke-Install *> $null
Check 'partial: warning names Light (TTL 7)' $script:Warned (T 'inst_warn_partial' @('Light (TTL 7)'))
Check 'partial: installs Light with TTL 7' ($script:Installed -like '--fake-ttl 7*') True
Check 'partial: saved as automatic' "$($script:Saved.strategy)/$($script:Saved.ttl)/$($script:Saved.manualStrategy)" '1/7/False'
Check 'partial: nothing left alone' "$(@($script:Saved.autoExclude).Count) $($script:SummaryManual)" '0 False'

# ---- automatic: sites measuring left alone are saved and given to the service
function Find-WorkingStrategy($State) { return [pscustomobject]@{ Index = 0; Safe = 0; Ttl = 0; SafeTtl = 0; Spare = @('rbxcdn.com') } }
$script:Infos = @()
Invoke-Install *> $null
Check 'spared: saved' ($script:Saved.autoExclude -join ',') 'rbxcdn.com'
Check 'spared: the service gets the exclude file' ($script:Installed -like '*--exclude-file*exclude.txt*') True
Check 'spared: the panel says so' ($script:Infos -contains (T 'inst_info_spared' @(1))) True

# ---- the last check: a pinned name that does not answer is named, with the file, apart from the rest
Set-Content -LiteralPath $HostsFile -Encoding ASCII -Value '18.65.0.15 tr.rbxcdn.com'
$script:Plan = @{}; $script:DefaultFail = @($cdn); $script:CurrentArgs = ''
$script:Warned = $null; $script:Infos = @()
Invoke-Install *> $null
Check 'hosts pin: the dead address is named' $script:Warned (T 'warn_hosts_pin' @('tr.rbxcdn.com', '18.65.0.15'))
Check 'hosts pin: the file is shown' ($script:Infos -contains (T 'info_hosts_file' @($HostsFile))) True
Check 'hosts pin: the summary leaves it out' (($script:SummaryHosts | Sort-Object) -join ',') 'cdn.discordapp.com,discord.com,gateway.discord.gg,www.roblox.com'
Set-Content -LiteralPath $HostsFile -Value '' -Encoding ASCII

# ---- labels and formatting
$picked = New-TestState 2; $picked.manualStrategy = $true
Check 'label: manual' (Get-StrategyLabel $picked) 'Strong (picked by hand)'
Check 'label: auto' (Get-StrategyLabel (New-TestState 1)) 'Light'
Check 'quic: off in Direct mode even when quic pref is on' (Test-QuicActive (New-TestState 7)) False
Check 'quic: on in Balanced mode when quic pref is on' (Test-QuicActive (New-TestState 0)) True
$qOff = New-TestState 0; $qOff.quic = $false
Check 'quic: off in Balanced mode when quic pref is off' (Test-QuicActive $qOff) False
$trayText = [IO.File]::ReadAllText((Join-Path $ScriptDir 'tray.ps1'), [Text.Encoding]::UTF8)
Check 'tray: version matches panel' ([regex]::Match($trayText, "\`$AppVersion\s*=\s*'([^']+)'").Groups[1].Value) $AppVersion
Initialize-Language 'tr'
Check 'cpu 0 is formatted (tr)' ((T 'cpu_unit' @(0.0)) -notmatch '\{0') True
Check 'cpu 0 is formatted (en)' (($script:LangDict.en.cpu_unit -f 0.0) -notmatch '\{0') True
Check 'list count 0 is formatted' ((T 'list_exclude' @(0)) -notmatch '\{0') True

# ---- state: the new flag is read and normalised
$tmp = Join-Path $env:TEMP ("ghostdpi-test-{0}.json" -f [guid]::NewGuid())
function Get-ActiveStateFile { return $tmp }
Remove-Item Function:\Get-State
. ([scriptblock]::Create(([regex]::Match($text, '(?s)function Get-State \{.*?\r?\n\}')).Value))
'{"strategy":1,"manualStrategy":true}' | Set-Content -LiteralPath $tmp -Encoding UTF8
Check 'state: manual read' (Get-State).manualStrategy True
'{"strategy":1}' | Set-Content -LiteralPath $tmp -Encoding UTF8
Check 'state: 1.5.0 file is automatic' (Get-State).manualStrategy False
'{"strategy":1,"manualStrategy":"no"}' | Set-Content -LiteralPath $tmp -Encoding UTF8
Check 'state: junk is automatic' (Get-State).manualStrategy False
'{"strategy":1,"autoExclude":["rbxcdn.com","",null,"rbxcdn.com"]}' | Set-Content -LiteralPath $tmp -Encoding UTF8
Check 'state: spared sites read and cleaned' ((Get-State).autoExclude -join ',') 'rbxcdn.com'
'{"strategy":1}' | Set-Content -LiteralPath $tmp -Encoding UTF8
Check 'state: 1.5.1 file spares nothing' @((Get-State).autoExclude).Count 0
'{"dnsProfile":"cloudflare-sec"}' | Set-Content -LiteralPath $tmp -Encoding UTF8
Check 'state: cloudflare-sec profile kept' (Get-State).dnsProfile 'cloudflare-sec'
'{"dnsProfile":"dnssb"}' | Set-Content -LiteralPath $tmp -Encoding UTF8
Check 'state: dnssb profile kept' (Get-State).dnsProfile 'dnssb'
'{"dnsProfile":"adguard-unfiltered"}' | Set-Content -LiteralPath $tmp -Encoding UTF8
Check 'state: adguard-unfiltered profile kept' (Get-State).dnsProfile 'adguard-unfiltered'

# ---- 4-tier DNS wizard & fastest-DNS selection
$bench = @(
    [pscustomobject]@{ Profile = 'cloudflare'; Ok = $true;  DohMs = 44; CdnTcpMs = 42; Score = 128 },
    [pscustomobject]@{ Profile = 'google';     Ok = $true;  DohMs = 23; CdnTcpMs = 5;  Score = 33 },
    [pscustomobject]@{ Profile = 'quad9';      Ok = $false; DohMs = 0;  CdnTcpMs = 0;  Score = 0 },
    [pscustomobject]@{ Profile = 'adguard-unfiltered'; Ok = $true; DohMs = 46; CdnTcpMs = 15; Score = 76 }
)
Check 'dns bench: picks lowest score among passing servers' (Select-BestDns $bench).Profile 'google'
Check 'dns bench: returns null when all fail' ($null -eq (Select-BestDns @([pscustomobject]@{ Profile = 'google'; Ok = $false; Score = 10 }))) True

Check 'wizard: tier 1 speed picks fastest' (Resolve-DnsChoice '1' $false $false 'google') 'google'
Check 'wizard: tier 1 + adblock uses adblock' (Resolve-DnsChoice '1' $true $false 'google') 'adblock'
Check 'wizard: tier 2 privacy uses cloudflare' (Resolve-DnsChoice '2' $false $false 'google') 'cloudflare'
Check 'wizard: tier 2 + malware uses cloudflare-sec' (Resolve-DnsChoice '2' $false $true 'google') 'cloudflare-sec'
Check 'wizard: tier 3 security uses quad9' (Resolve-DnsChoice '3' $false $false 'google') 'quad9'
Check 'wizard: tier 4 max privacy uses dnssb' (Resolve-DnsChoice '4' $false $false 'google') 'dnssb'
Check 'wizard: tier 4 + adblock uses adblock' (Resolve-DnsChoice '4' $true $false 'google') 'adblock'

# ---- every DNS profile has EN and TR labels
$allLabelsOk = $true
foreach ($lg in 'en', 'tr') {
    Initialize-Language $lg
    foreach ($pk in $DnsProfileKeys) {
        if ((Get-DnsShort $pk) -eq "dns_${pk}_short" -or (Get-DnsDesc $pk) -eq "dns_${pk}_desc") { $allLabelsOk = $false }
    }
}
Check 'dns profiles: all 8 profiles have EN and TR labels' $allLabelsOk True

# ---- Windows DoH bypass detection
$dohList = @(
    [pscustomobject]@{ ServerAddress = '1.1.1.1'; AutoUpgrade = $true },
    [pscustomobject]@{ ServerAddress = '8.8.8.8'; AutoUpgrade = $false }
)
Check 'doh bypass: detects active AutoUpgrade IP' ((Find-DohBypassIps @('1.1.1.1', '8.8.8.8') $dohList) -join ',') '1.1.1.1'
Check 'doh bypass: clean when active IP has AutoUpgrade off' ((Find-DohBypassIps @('8.8.8.8', '8.8.4.4') $dohList) -join ',') ''

# ---- clearer adblock wording & provider visibility
Initialize-Language 'en'
Check 'adblock short names AdGuard (en)' ((Get-DnsShort 'adblock') -like '*AdGuard*') True
Check 'adblock prompt names chosen provider and AdGuard (en)' ((T 'dns_wiz_ask_adblock_replace' @('Google')) -like '*Google*AdGuard*') True
Initialize-Language 'tr'
Check 'adblock short names AdGuard (tr)' ((Get-DnsShort 'adblock') -like '*AdGuard*') True
Check 'adblock prompt names chosen provider and AdGuard (tr)' ((T 'dns_wiz_ask_adblock_replace' @('Google')) -like '*Google*AdGuard*') True

# ---- failure cause classification & self-healing
$mixed = @(
    [pscustomobject]@{ Host = 'a'; Tls = $true;  Dns = $true;  Tcp = $true;  Error = '' },
    [pscustomobject]@{ Host = 'b'; Tls = $false; Dns = $false; Tcp = $false; Error = 'dns' },
    [pscustomobject]@{ Host = 'c'; Tls = $false; Dns = $true;  Tcp = $false; Error = 'tcp-timeout' },
    [pscustomobject]@{ Host = 'd'; Tls = $false; Dns = $true;  Tcp = $true;  Error = 'tls-timeout' },
    [pscustomobject]@{ Host = 'e'; Tls = $false; Dns = $true;  Tcp = $true;  Error = 'tls-cert' },
    [pscustomobject]@{ Host = 'f'; Tls = $false; Dns = $true;  Tcp = $true;  Error = 'tls-reset' }
)
$fc = Get-FailureCauses $mixed
Check 'failure causes: classifies all 5 failure kinds accurately' "$($fc.Total)/$($fc.Dns)/$($fc.TcpFail)/$($fc.TlsTimeout)/$($fc.TlsCert)/$($fc.TlsReset)" '5/1/1/1/1/1'
$fcEmpty = Get-FailureCauses @([pscustomobject]@{ Host = 'ok'; Tls = $true; Dns = $true; Tcp = $true; Error = '' })
Check 'failure causes: zero when all pass' $fcEmpty.Total 0

$script:DohFixedIps = @()
$script:Rechecked = $false
function Get-WindowsDohBypass { return @('1.1.1.1') }
function Repair-WindowsDohBypass([string[]]$Ips) { $script:DohFixedIps = $Ips; return $true }
function Read-YesNo([string]$Question) { return $true }
function Invoke-Probe([string[]]$Hosts, [string[]]$Ips = $null, [int]$TimeoutMs = 0) {
    $script:Rechecked = $true
    return @($Hosts | ForEach-Object { [pscustomobject]@{ Host = $_; Tls = $true; TcpMs = 10; TlsMs = 20; Error = '' } })
}
$fixState = New-TestState 0
Resolve-AccessFailures $fixState @([pscustomobject]@{ Host = 'discord.com'; Tls = $false; Dns = $false; Tcp = $false; Error = 'dns' }) @('discord.com') @()
Check 'self-heal: repairs Windows DoH bypass on DNS failure' ($script:DohFixedIps -join ',') '1.1.1.1'
Check 'self-heal: re-probes access after repair' $script:Rechecked True

# ---- version parity across engine and scripts
$commonH = [IO.File]::ReadAllText((Join-Path $RootDir 'engine\common.h'), [Text.Encoding]::UTF8)
Check 'engine: common.h version matches panel' ([regex]::Match($commonH, 'GHOSTDPI_VERSION\s+"([^"]+)"').Groups[1].Value) $AppVersion

Remove-Item -LiteralPath $tmp -Force
Remove-Item -LiteralPath $HostsFile -Force -ErrorAction SilentlyContinue

Write-Host ''
if ($script:fails) { Write-Host "$($script:fails) FAILED" -ForegroundColor Red; exit 1 }
Write-Host 'ALL PASSED' -ForegroundColor Green

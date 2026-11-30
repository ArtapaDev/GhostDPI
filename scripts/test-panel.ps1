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
function Invoke-Probe([string[]]$Hosts, [string[]]$Ips = $null, [int]$TimeoutMs = 0) {
    if ($Ips) { return @($Hosts | ForEach-Object { [pscustomobject]@{ Host = $_; Tls = $true } }) }
    $fail = if ($script:Plan.ContainsKey($script:CurrentArgs)) { $script:Plan[$script:CurrentArgs] } else { $script:DefaultFail }
    return @($Hosts | ForEach-Object { [pscustomobject]@{ Host = $_; Tls = -not ($fail -contains $_) } })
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
    $script:Plan = $Plan; $script:DefaultFail = $DefaultFail; $script:Tried.Clear()
    return Find-WorkingStrategy $State
}
Initialize-Language 'en'

# 1. The friend's line: Light opens all but the image server, Balanced also misses the gateway.
$r = Run @{ $light = @($cdn); $balanced = @($cdn, 'gateway.discord.gg') } $priority (New-TestState 2)
Check 'friend: nothing opens all' $r.Index -1
Check 'friend: Light opens more Discord/Roblox, so it is installed' "$($r.Safe)/$($r.SafeTtl)" '1/0'
Check 'friend: every preset and 10 TTL runs tried' $script:Tried.Count 18

# 2. A tie: Balanced keeps it, even after the saved preset (Strong) and Direct.
$r = Run @{ $light = @($cdn); $balanced = @($cdn); $strong = @($cdn) } $priority (New-TestState 2)
Check 'tie: Balanced wins' "$($r.Safe)/$($r.SafeTtl)" '0/0'

# 3. Light with TTL 8 opens everything: installed at once with its TTL.
$r = Run @{ $light = @($cdn); '--fake-ttl 8' = @() } $priority (New-TestState 0)
Check 'Light TTL 8 opens all' "$($r.Index)/$($r.Ttl)" '1/8'
Check 'Balanced TTLs come before Light TTLs' ($script:Tried -contains '--fake-badsum --fake-badseq --fake-ttl 8') True

# 4. Nothing blocked: Direct, as before.
$r = Run @{} @() (New-TestState 0)
Check 'nothing blocked: Direct' $r.Index 7
Check 'nothing blocked: one run' $script:Tried.Count 1

# 5. Discord and Roblox before the user's own sites.
$st = New-TestState 0 @('example.org')
$r = Run @{ $strong = @('example.org'); $light = @($cdn); $balanced = @($cdn, 'example.org') } ($priority + 'example.org') $st
Check 'priority: Strong opens every Discord/Roblox address' "$($r.Safe)/$($r.SafeTtl)" '2/0'

# 6. Direct ties with Balanced: Balanced, the default.
$r = Run @{} @($cdn) (New-TestState 0)
Check 'Direct ties: Balanced' "$($r.Safe)/$($r.SafeTtl)" '0/0'

# 7. A preset that breaks the internet never wins.
$r = Run @{ $strong = $controls; $light = @($cdn) } $priority (New-TestState 0)
Check 'no internet: never chosen' "$($r.Safe)/$($r.SafeTtl)" '1/0'

# 8. A Light TTL that only opens more than the rest (no full pass) is the fallback with its TTL.
$r = Run @{ $light = @($cdn, 'gateway.discord.gg'); '--fake-ttl 7' = @($cdn) } $priority (New-TestState 0)
Check 'fallback keeps its TTL' "$($r.Safe)/$($r.SafeTtl)" '1/7'

# ---- manual preset: Install / Repair keeps it and does not measure
$script:Installed = $null
$handState = [pscustomobject]@{ version = '1.5.0'; lang = 'en'; strategy = 2; manualStrategy = $true; ttl = 0; dns = $true
                             dnsProfile = 'cloudflare'; quic = $true; listMode = 'all'; exclude = @(); include = @()
                             sites = @(); consent = 'install' }
function Get-State { return $handState }
function Find-WorkingStrategy($State) { throw 'measured a hand-picked preset' }
function Stop-Engine { }
function Remove-LegacySetup { }
function Copy-Engine { }
function Sync-HostlistFiles($State, [string]$DataDir) { }
function Install-EngineService([string]$EngineArgs) { $script:Installed = $EngineArgs }
function Save-State($State, [string]$Path = $null) { $script:Saved = $State }
function Remove-OldEngineFiles { }
function Show-AccessSummary($Results) { }
function Read-YesNo([string]$Question) { return $false }
function Write-Step([string]$Text) { $script:Steps += @($Text) }
function Write-Info([string]$Text) { $script:Infos += @($Text) }
function Write-Bad([string]$Text) { Write-Host "  bad: $Text" }
function Restore-PreviousService { }
$script:Steps = @(); $script:Infos = @()
Invoke-Install *> $null
Check 'manual: kept, not measured' ($script:Installed -like '--split-sni --fake-badsum --fake-badseq --fake-repeat 2*') True
Check 'manual: step says so' ($script:Steps -contains (T 'inst_step2_manual' @('Strong'))) True
Check 'manual: tells how to measure again' ($script:Infos -contains (T 'inst_info_manual')) True
Check 'manual: still manual after repair' $script:Saved.manualStrategy True

# ---- automatic: a partial result names the preset with its TTL and installs both
$handState.manualStrategy = $false
function Find-WorkingStrategy($State) { return [pscustomobject]@{ Index = -1; Safe = 1; Ttl = 0; SafeTtl = 7 } }
function Write-Warn([string]$Text) { $script:Warned = $Text }
Invoke-Install *> $null
Check 'partial: warning names Light (TTL 7)' $script:Warned (T 'inst_warn_partial' @('Light (TTL 7)'))
Check 'partial: installs Light with TTL 7' ($script:Installed -like '--fake-ttl 7*') True
Check 'partial: saved as automatic' "$($script:Saved.strategy)/$($script:Saved.ttl)/$($script:Saved.manualStrategy)" '1/7/False'

# ---- labels and formatting
$picked = New-TestState 2; $picked.manualStrategy = $true
Check 'label: manual' (Get-StrategyLabel $picked) 'Strong (picked by hand)'
Check 'label: auto' (Get-StrategyLabel (New-TestState 1)) 'Light'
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
Remove-Item -LiteralPath $tmp -Force

Write-Host ''
if ($script:fails) { Write-Host "$($script:fails) FAILED" -ForegroundColor Red; exit 1 }
Write-Host 'ALL PASSED' -ForegroundColor Green

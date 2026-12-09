#requires -version 5.1
<#
.SYNOPSIS
  Monitor de rede PASSIVO para Escape from Tarkov (lado do cliente). Nao exige admin.

.DESCRIPTION
  - Descobre o servidor de cada raid lendo os logs do proprio jogo (somente leitura de arquivo):
      application_*.log         -> "profileStatus: ... Ip: X, Port: Y, Location: Z, Sid: S"  (inicio da raid)
      network-connection_*.log  -> Disconnected / Statistics (rtt e perda UDP medidos pelo jogo) / Timeout
  - No inicio de cada raid faz um traceroute e depois sonda EM PARALELO, 1x por segundo:
      gateway + cada salto do caminho + servidor da raid (ICMP echo).
  - Grava CSV (uma linha por alvo por segundo) e, no fim de cada raid, um relatorio com o veredito.
  - Nao le memoria do jogo, nao injeta nada, nao instala hook de teclado.

  REGRA DE ANALISE: roteadores de transito limitam a taxa de resposta ICMP. Perda em salto
  intermediario so conta se PERSISTIR em todos os saltos seguintes ate o destino.
  O numero que vale e o do ultimo salto.

.EXAMPLE
  .\tarkov-netmon.ps1                                   # monitor ao vivo (deixe rodando enquanto joga)
  .\tarkov-netmon.ps1 -Historico -Desde 2026-12-08      # lista raids passadas a partir dos logs do jogo
  .\tarkov-netmon.ps1 -Report .\dados\netmon_X.csv      # refaz os relatorios a partir de um CSV
  .\tarkov-netmon.ps1 -TestTarget 1.1.1.1 -TestSeconds 30   # simula uma raid para testar
#>
[CmdletBinding()]
param(
  [string]$LogsDir,
  [string]$OutDir,
  [int]$TimeoutMs = 900,
  [double]$LossThreshold = 0.5,
  [int]$MaxHops = 30,
  [string]$Report,
  [switch]$Historico,
  [datetime]$Desde = (Get-Date).Date.AddDays(-7),
  [string]$TestTarget,
  [int]$TestSeconds = 30,
  # alvos fixos, sondados SEMPRE (dentro e fora de raid)
  [string[]]$RefProvedor = @('172.31.255.90', '170.238.151.0', '170.238.151.1'),
  [string[]]$RefExterno = @('8.8.8.8', '1.1.1.1'),
  [string]$NtpServer = 'a.st1.ntp.br',
  [switch]$NoTimeSync,
  [int]$WebPort = 8765,
  [switch]$NoBrowser
)

$ErrorActionPreference = 'Stop'
if (-not $OutDir) { $OutDir = Join-Path $PSScriptRoot 'dados' }
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$inv = [System.Globalization.CultureInfo]::InvariantCulture
$MarksFile = Join-Path $OutDir 'marcas.txt'
try { (Get-Process -Id $PID).PriorityClass = 'BelowNormal' } catch {}

if (-not $LogsDir) {
  $inst = Get-ItemProperty 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue |
    Where-Object { $_.DisplayName -eq 'Escape from Tarkov' -and $_.InstallLocation } | Select-Object -First 1
  if ($inst) { $LogsDir = Join-Path $inst.InstallLocation 'Logs' } else { $LogsDir = 'C:\Battlestate Games\Escape from Tarkov\Logs' }
}

# ---------------------------------------------------------------- utilitarios
function F($v, [int]$d = 1) { if ($null -eq $v -or ($v -is [string] -and $v -eq '')) { return '' };([double]$v).ToString("F$d", $inv) }
# Todos os carimbos de tempo gravados: ISO 8601 com fuso explicito (ex.: 2026-12-09T21:54:03.120-03:00)
function Ts([datetime]$t) { $t.ToString('yyyy-MM-ddTHH:mm:ss.fffzzz', $inv) }
function TsMin([datetime]$t) { $t.ToString('yyyy-MM-ddTHH:mmzzz', $inv) }
# Linha de log do jogo: hora local do PC, sem fuso
function Parse-Ts([string]$s) { [datetime]::ParseExact($s.Substring(0, 23), 'yyyy-MM-dd HH:mm:ss.fff', $inv) }
# Aceita ISO com fuso (formato atual) ou o formato antigo sem fuso
function Parse-Iso([string]$s) {
  $s = $s.Trim()
  if ($s -match '[+-]\d\d:\d\d$') { return [DateTimeOffset]::ParseExact($s, 'yyyy-MM-ddTHH:mm:ss.fffzzz', $inv).LocalDateTime }
  [datetime]::ParseExact($s.Replace('T', ' '), 'yyyy-MM-dd HH:mm:ss.fff', $inv)
}
$reIso = '\d{4}-\d\d-\d\d[ T]\d\d:\d\d:\d\d\.\d{3}(?:[+-]\d\d:\d\d)?'
function Parse-D([string]$s) { [double]::Parse($s.Trim(), [System.Globalization.NumberStyles]::Float, $inv) }

$script:dns = @{}
function Get-Rdns([string]$ip) {
  if (-not $ip -or $ip -eq '*') { return '' }
  if ($script:dns.ContainsKey($ip)) { return $script:dns[$ip] }
  if ($script:noDns) { return '' }
  $n = ''
  try {
    $r = Resolve-DnsName -Name $ip -Type PTR -QuickTimeout -DnsOnly -ErrorAction Stop | Where-Object { $_.NameHost } | Select-Object -First 1
    if ($r) { $n = $r.NameHost }
  } catch {}
  $script:dns[$ip] = $n
  $n
}

function IpName([string]$ip) { $n = Get-Rdns $ip; if ($n) { return "$ip $n" }; $ip }

function Get-Gateway {
  $r = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
    Where-Object { $_.NextHop -and $_.NextHop -ne '0.0.0.0' } | Sort-Object RouteMetric | Select-Object -First 1
  if ($r) { return $r.NextHop }
  $null
}

# ---------------------------------------------------------------- meio de conexao (cabo / Wi-Fi)
function Get-LinkInfo {
  $o = [pscustomobject]@{ T = (Get-Date); Medium = '?'; Adapter = ''; Speed = ''; Ssid = ''; Band = ''; Channel = ''; Rssi = ''; Signal = ''; Radio = ''; Rx = ''; Tx = ''; Note = ''; Text = '' }
  try {
    $r = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction Stop | Where-Object { $_.NextHop -ne '0.0.0.0' } | Sort-Object RouteMetric | Select-Object -First 1
    $a = Get-NetAdapter -InterfaceIndex $r.ifIndex -ErrorAction Stop
    $o.Adapter = "$($a.Name) ($($a.InterfaceDescription))"; $o.Speed = "$($a.LinkSpeed)"
    $isWifi = ("$($a.PhysicalMediaType) $($a.MediaType) $($a.InterfaceDescription)" -match '802\.11|Wireless|Wi-?Fi|WLAN')
    if (-not $isWifi) { $o.Medium = 'cabo' }
    else {
      $o.Medium = 'Wi-Fi'
      $lines = @(netsh wlan show interfaces 2>&1 | ForEach-Object { "$_" })
      function Pick($pat) { foreach ($l in $lines) { if ($l -match $pat) { return $Matches[$Matches.Count - 1].Trim() } }; '' }
      $o.Ssid = Pick '^\s*SSID\s*:\s*(.+)$'
      $o.Band = Pick '^\s*(Band|Banda)\s*:\s*(.+)$'
      $o.Channel = Pick '^\s*(Channel|Canal)\s*:\s*(.+)$'
      $o.Rssi = Pick '^\s*Rssi\s*:\s*(.+)$'
      $o.Signal = Pick '^\s*(Signal|Sinal)\s*:\s*(.+)$'
      $o.Radio = Pick '^\s*(Radio type|Tipo de r\S*dio)\s*:\s*(.+)$'
      $o.Rx = Pick '^\s*(Receive rate|Taxa de recep\S*o)[^:]*:\s*(.+)$'
      $o.Tx = Pick '^\s*(Transmit rate|Taxa de transmiss\S*o)[^:]*:\s*(.+)$'
      if (-not $o.Ssid -and -not $o.Signal) { $o.Note = 'netsh sem dados: ' + (($lines | Where-Object { $_.Trim() } | Select-Object -First 2) -join ' ') }
    }
  } catch { $o.Note = "falha ao ler adaptador: $($_.Exception.Message)" }
  if ($o.Medium -eq 'Wi-Fi') {
    $o.Text = "Wi-Fi | adaptador $($o.Adapter) | SSID $($o.Ssid) | banda $($o.Band) | canal $($o.Channel) | RSSI $($o.Rssi) | sinal $($o.Signal) | radio $($o.Radio) | taxa rx $($o.Rx) tx $($o.Tx) Mbps $($o.Note)".Trim()
  } else {
    $o.Text = "$($o.Medium) | adaptador $($o.Adapter) | link $($o.Speed) $($o.Note)".Trim()
  }
  $o
}

# ---------------------------------------------------------------- relogio
function Measure-ClockOffset {
  # w32tm /stripchart nao exige admin; devolve a mediana do deslocamento (s) informado pelo w32tm
  $vals = @()
  try {
    $out = & w32tm /stripchart /computer:$NtpServer /samples:3 /dataonly 2>&1
    foreach ($l in $out) { if ("$l" -match ',\s*([+-]\d+\.\d+)s') { $vals += (Parse-D $Matches[1]) } }
  } catch {}
  if (-not $vals.Count) { return $null }
  $s = @($vals | Sort-Object); $s[[int][Math]::Floor($s.Count / 2)]
}

function Invoke-TimeSync {
  $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
  $before = Measure-ClockOffset
  $res = 'nao executado (-NoTimeSync)'
  if (-not $NoTimeSync) {
    $cmd = '/c net start w32time >nul 2>&1 & w32tm /resync /rediscover'
    try {
      if ($isAdmin) { $p = Start-Process cmd.exe -ArgumentList $cmd -WindowStyle Hidden -Wait -PassThru }
      else {
        Write-Host '  w32tm /resync exige admin: aceite o aviso do Windows (UAC) para sincronizar o relogio...' -ForegroundColor Yellow
        $p = Start-Process cmd.exe -ArgumentList $cmd -Verb RunAs -WindowStyle Hidden -Wait -PassThru
      }
      if ($p.ExitCode -eq 0) { $res = 'OK' } else { $res = "falhou (codigo $($p.ExitCode))" }
    } catch { $res = 'nao executado (admin recusado no UAC)' }
  }
  $after = Measure-ClockOffset
  $t = Get-Date
  $txt = "w32tm /resync: $res em $(Ts $t) | deslocamento contra $NtpServer (w32tm): antes $(F $before 3) s, depois $(F $after 3) s"
  [pscustomobject]@{ T = $t; Result = $res; Before = $before; After = $after; Text = $txt }
}

# ---------------------------------------------------------------- referencias (gateway / provedor / externo)
function Get-RefVerdict($stats, [double]$thr) {
  $gw = @($stats | Where-Object { $_.Type -eq 'gateway' -and $_.Lost -lt $_.Sent }) | Select-Object -First 1
  $prov = @($stats | Where-Object { $_.Type -eq 'ref_provedor' -and $_.Lost -lt $_.Sent })
  $ext = @($stats | Where-Object { $_.Type -eq 'ref_externo' -and $_.Lost -lt $_.Sent })
  # minimo entre os alvos que respondem: um alvo sozinho pode estar limitando ICMP
  function MinLoss($a) { if (-not $a.Count) { return $null }; ($a | Measure-Object LossPct -Minimum).Minimum }
  $g = $null; if ($gw) { $g = $gw.LossPct }
  $p = MinLoss $prov; $e = MinLoss $ext
  $txt = "gateway $(F $g 2)% | provedor (menor perda entre os que respondem) $(F $p 2)% | externo $(F $e 2)%  -> "
  if ($null -ne $g -and $g -ge $thr) { $txt += 'PERDA JA NO GATEWAY: problema na rede de casa (cabo/Wi-Fi/roteador/PC).' }
  elseif ($null -ne $p -and $p -ge $thr) { $txt += 'gateway limpo, PERDA ATE O PROVEDOR: problema na ULTIMA MILHA (entre a casa e o nucleo do provedor), nao no transito.' }
  elseif ($null -ne $e -and $e -ge $thr) { $txt += 'ate o provedor limpo, perda so nas referencias externas: alem do provedor (transito/peering).' }
  elseif ($null -eq $p) { $txt += 'nenhuma referencia do provedor respondeu; trecho ate o provedor nao avaliado.' }
  else { $txt += 'trecho PC -> gateway -> provedor limpo.' }
  $txt
}

# ---------------------------------------------------------------- dono do IP (RDAP, com cache local)
# Consulta https://rdap.org/ip/<ip> (redireciona para registro.br / LACNIC / ARIN / RIPE...) uma vez por IP.
# Cache em dados\rdap_cache.json; falhas nao vao para o cache e sao tentadas de novo depois de 30 min.
$RdapCacheFile = Join-Path $OutDir 'rdap_cache.json'
$script:rdap = @{}
$script:rdapFail = @{}
try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch {}
if (Test-Path -LiteralPath $RdapCacheFile) {
  try {
    $c = [System.IO.File]::ReadAllText($RdapCacheFile) | ConvertFrom-Json
    foreach ($p in $c.PSObject.Properties) { $script:rdap[$p.Name] = $p.Value }
  } catch {}
}

function Test-PrivateIp([string]$ip) {
  $ip -match '^(10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.)'
}

function Get-RdapLabel([string]$ip) {
  if (-not $ip -or $ip -eq '*') { return '' }
  if (Test-PrivateIp $ip) {
    if ($ip -match '^100\.') { return 'privado (CGNAT, sem dono publico)' }
    return 'privado (sem dono publico)'
  }
  if (-not $script:rdap.ContainsKey($ip)) { return 'RDAP nao consultado' }
  $x = $script:rdap[$ip]
  $a = 'AS?'; if ($x.Asn) { $a = "AS$($x.Asn)" }
  $s = "$a $($x.Org)".Trim()
  if ("$($x.Asn)" -eq '26162' -or "$($x.Org)" -match 'PTT|IX\.br|Ponto BR') { $s += ' [IX.br]' }
  $s
}

function Invoke-RdapLookup([string]$ip) {
  $r = Invoke-WebRequest -Uri "https://rdap.org/ip/$ip" -UseBasicParsing -TimeoutSec 8 -MaximumRedirection 5 -Headers @{ Accept = 'application/rdap+json, application/json' }
  $txt = $r.Content; if ($txt -is [byte[]]) { $txt = [System.Text.Encoding]::UTF8.GetString($txt) }
  $j = $txt | ConvertFrom-Json
  $asn = ''
  foreach ($p in $j.PSObject.Properties) {
    if ($p.Name -match 'autnum') {
      $v = @($p.Value) | Where-Object { "$_" -match '\d' } | Select-Object -First 1
      if ($v) { $asn = "$v" -replace '[^\d]', ''; break }
    }
  }
  $org = ''
  $ents = @($j.entities)
  $reg = @($ents | Where-Object { $_.roles -contains 'registrant' }) + $ents
  foreach ($e in $reg) {
    if (-not $e.vcardArray) { continue }
    $fn = @($e.vcardArray[1] | Where-Object { $_[0] -eq 'fn' }) | Select-Object -First 1
    if ($fn -and $fn[3]) { $org = "$($fn[3])"; break }
  }
  if (-not $org) { $org = "$($j.name)" }
  [pscustomobject]@{ Asn = $asn; Org = $org; Net = "$($j.handle)"; Fonte = $r.BaseResponse.ResponseUri.Host; Consultado = (Ts (Get-Date)) }
}

# Consulta os IPs publicos ainda sem cache, dentro de um limite de tempo (para nunca travar o monitor).
function Update-Rdap($ips, [int]$budgetSec = 20) {
  $todo = @($ips | Where-Object { $_ -and $_ -ne '*' -and -not (Test-PrivateIp $_) -and -not $script:rdap.ContainsKey($_) -and
      -not ($script:rdapFail.ContainsKey($_) -and ((Get-Date) - $script:rdapFail[$_]).TotalMinutes -lt 30) } | Select-Object -Unique)
  if (-not $todo.Count) { return }
  $t0 = Get-Date; $new = 0
  foreach ($ip in $todo) {
    if (((Get-Date) - $t0).TotalSeconds -ge $budgetSec) { break }
    try { $script:rdap[$ip] = Invoke-RdapLookup $ip; $new++ }
    catch { $script:rdapFail[$ip] = Get-Date }
  }
  if ($new) {
    try {
      $o = New-Object psobject
      foreach ($k in ($script:rdap.Keys | Sort-Object)) { $o | Add-Member -NotePropertyName $k -NotePropertyValue $script:rdap[$k] }
      $tmp = $RdapCacheFile + '.tmp'
      [System.IO.File]::WriteAllText($tmp, ($o | ConvertTo-Json -Depth 4), (New-Object System.Text.UTF8Encoding($false)))
      Move-Item -LiteralPath $tmp -Destination $RdapCacheFile -Force
    } catch {}
  }
}

# Agrupa os saltos consecutivos pelo dono (ASN): mostra onde uma rede termina e a proxima comeca.
function Get-AsBoundaries($path) {
  $out = New-Object System.Collections.Generic.List[object]
  $seg = $null
  foreach ($h in $path) {
    if ($h.Ip -eq '*') { continue }
    $lab = Get-RdapLabel $h.Ip
    # agrupa pelo ASN (o mesmo AS pode ter blocos com titulares diferentes); sem ASN, pelo rotulo
    $key = $lab; if ($lab -like 'privado*') { $key = 'privado' } elseif ($lab -match '^AS(\d+)') { $key = "AS$($Matches[1])" }
    if ($seg -and $seg.Key -eq $key) {
      $seg.Last = $h.Hop
      if ($key -like 'AS*' -and $seg.Label -notlike "*$(($lab -replace '^AS\S+\s*', '') -replace ' \[IX\.br\]', '')*") { $seg.Label += ' / ' + ($lab -replace '^AS\S+\s*', '') }
      continue
    }
    if ($seg) { $out.Add($seg) }
    $seg = [pscustomobject]@{ Key = $key; Label = $lab; First = $h.Hop; Last = $h.Hop }
  }
  if ($seg) { $out.Add($seg) }
  $lines = New-Object System.Collections.Generic.List[string]
  foreach ($s in $out) {
    $r = "salto $($s.First)"; if ($s.Last -ne $s.First) { $r = "saltos $($s.First)-$($s.Last)" }
    $lines.Add(('  {0,-12} {1}' -f $r, $s.Label))
  }
  , $lines.ToArray()
}

# ---------------------------------------------------------------- parser dos logs do jogo
$reStart   = 'profileStatus:.*?Ip: ([\d\.]+), Port: (\d+), Location: ([^,]+), Sid: ([^,''\s]+)'
$reStats   = 'network-connection\|Statistics \(address: ([\d\.]+):(\d+), rtt: ([^,]+), lose: ([^,]+), sent: (\d+), received: (\d+)\)'
$reTimeout = 'network-connection\|(?:Error\|)?Timeout: (.+?) \(address: ([\d\.]+):(\d+)\)'
$reDisc    = "network-connection\|Enter to the 'Disconnected' state \(address: ([\d\.]+):(\d+)"

# Devolve um objeto de evento (ou $null) para uma linha de log.
function Parse-GameLine([string]$line) {
  if ($line.Length -lt 24 -or $line[4] -ne '-') { return $null }
  if ($line -match $reStart) {
    return [pscustomobject]@{ Kind = 'start'; T = (Parse-Ts $line); Ip = $Matches[1]; Port = $Matches[2]; Map = $Matches[3].Trim(); Sid = $Matches[4] }
  }
  if ($line -match $reStats) {
    $lose = [Math]::Max(0.0, (Parse-D $Matches[4]))
    return [pscustomobject]@{ Kind = 'stats'; T = (Parse-Ts $line); Ip = $Matches[1]; Port = $Matches[2]; Rtt = (Parse-D $Matches[3]); LossPct = 100.0 * $lose; Sent = $Matches[5]; Recv = $Matches[6] }
  }
  if ($line -match $reTimeout) {
    return [pscustomobject]@{ Kind = 'timeout'; T = (Parse-Ts $line); Ip = $Matches[2]; Text = $Matches[1] }
  }
  if ($line -match $reDisc) {
    return [pscustomobject]@{ Kind = 'disc'; T = (Parse-Ts $line); Ip = $Matches[1] }
  }
  $null
}

# Le as linhas novas (completas) de um arquivo que o jogo ainda esta escrevendo.
$script:tail = @{}
function Read-NewLines([string]$path) {
  $pos = [long]0
  if ($script:tail.ContainsKey($path)) { $pos = $script:tail[$path] }
  $fs = $null
  try {
    $fs = [System.IO.File]::Open($path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, ([System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete))
    if ($fs.Length -lt $pos) { $pos = 0 }
    $len = [int]($fs.Length - $pos)
    if ($len -le 0) { return @() }
    [void]$fs.Seek($pos, [System.IO.SeekOrigin]::Begin)
    $bytes = New-Object byte[] $len
    $n = $fs.Read($bytes, 0, $len)
    if ($n -le 0) { return @() }
    $idx = [Array]::LastIndexOf($bytes, [byte]10, $n - 1)
    if ($idx -lt 0) { return @() }
    $script:tail[$path] = $pos + $idx + 1
    $txt = [System.Text.Encoding]::UTF8.GetString($bytes, 0, $idx + 1).TrimStart([char]0xFEFF)
    return @($txt -split "`r?`n" | Where-Object { $_ })
  } catch {
    return @()
  } finally {
    if ($fs) { $fs.Dispose() }
  }
}

# Eventos novos (em ordem de tempo) de uma pasta de log do jogo.
function Read-GameEvents([string]$dir) {
  $files = @(Get-ChildItem -LiteralPath $dir -File -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -like '*application_*.log' -or $_.Name -like '*network-connection_*.log' } | Sort-Object Name)
  $ev = New-Object System.Collections.Generic.List[object]
  $i = 0
  foreach ($f in $files) {
    foreach ($line in (Read-NewLines $f.FullName)) {
      $e = Parse-GameLine $line
      if ($e) { $e | Add-Member -NotePropertyName Seq -NotePropertyValue ($i++); $ev.Add($e) }
    }
  }
  @($ev | Sort-Object T, Seq)
}

function Get-LatestLogDir {
  Get-ChildItem -LiteralPath $LogsDir -Directory -Filter 'log_*' -ErrorAction SilentlyContinue |
    Sort-Object CreationTime -Descending | Select-Object -First 1
}

# ---------------------------------------------------------------- medicao
function Invoke-Trace([string]$dest, [int]$maxHops = 30, [int]$rounds = 3) {
  $buf = New-Object byte[] 32
  $hops = @{}
  $reachedAt = $null
  for ($r = 0; $r -lt $rounds; $r++) {
    $pings = New-Object System.Collections.Generic.List[object]
    $tasks = New-Object System.Collections.Generic.List[System.Threading.Tasks.Task]
    for ($t = 1; $t -le $maxHops; $t++) {
      $p = New-Object System.Net.NetworkInformation.Ping
      $o = New-Object System.Net.NetworkInformation.PingOptions($t, $true)
      $pings.Add($p)
      $tasks.Add($p.SendPingAsync($dest, 1500, $buf, $o))
    }
    try { [void][System.Threading.Tasks.Task]::WaitAll($tasks.ToArray(), 3000) } catch {}
    for ($t = 1; $t -le $maxHops; $t++) {
      $task = $tasks[$t - 1]
      if ($task.Status -ne 'RanToCompletion') { continue }
      $rep = $task.Result
      $st = $rep.Status.ToString()
      if ($st -eq 'TtlExpired' -or $st -eq 'TimeExceeded' -or $st -eq 'Success') {
        if (-not $hops.ContainsKey($t)) { $hops[$t] = $rep.Address.ToString() }
        if ($st -eq 'Success' -and ($null -eq $reachedAt -or $t -lt $reachedAt)) { $reachedAt = $t }
      }
    }
    foreach ($p in $pings) { $p.Dispose() }
  }
  $last = $reachedAt
  if ($null -eq $last) {
    $last = 0
    foreach ($k in $hops.Keys) { if ($k -gt $last) { $last = $k } }
  }
  $out = New-Object System.Collections.Generic.List[object]
  for ($t = 1; $t -le $last; $t++) {
    $ip = '*'
    if ($hops.ContainsKey($t)) { $ip = $hops[$t] }
    if ($t -eq $reachedAt) { $ip = $dest }
    $out.Add([pscustomobject]@{ Hop = $t; Ip = $ip })
  }
  , $out.ToArray()
}

function Invoke-ProbeRound($targets) {
  $buf = New-Object byte[] 32
  $pings = New-Object System.Collections.Generic.List[object]
  $tasks = New-Object System.Collections.Generic.List[System.Threading.Tasks.Task]
  foreach ($tg in $targets) {
    $p = New-Object System.Net.NetworkInformation.Ping
    $pings.Add($p)
    $tasks.Add($p.SendPingAsync($tg.Ip, $TimeoutMs, $buf))
  }
  try { [void][System.Threading.Tasks.Task]::WaitAll($tasks.ToArray(), $TimeoutMs + 300) } catch {}
  $res = New-Object System.Collections.Generic.List[object]
  for ($i = 0; $i -lt $targets.Count; $i++) {
    $tk = $tasks[$i]; $ok = $false; $rtt = $null
    if ($tk.Status -eq 'RanToCompletion' -and $tk.Result.Status -eq 'Success') { $ok = $true; $rtt = [double]$tk.Result.RoundtripTime }
    $res.Add([pscustomobject]@{ Ok = $ok; Rtt = $rtt })
  }
  foreach ($p in $pings) { $p.Dispose() }
  , $res.ToArray()
}

# ---------------------------------------------------------------- analise
function Get-TargetStats($records) {
  $h = @{}
  foreach ($r in $records) {
    if (-not $h.ContainsKey($r.Ip)) {
      $h[$r.Ip] = [pscustomobject]@{ Hop = [int]$r.Hop; Ip = $r.Ip; Type = $r.Type; Sent = 0; Lost = 0; Rtts = (New-Object System.Collections.Generic.List[double]) }
    }
    $s = $h[$r.Ip]; $s.Sent++
    if ($r.Ok) { $s.Rtts.Add([double]$r.Rtt) } else { $s.Lost++ }
  }
  foreach ($s in $h.Values) {
    $n = $s.Rtts.Count
    $loss = 0.0; if ($s.Sent) { $loss = 100.0 * $s.Lost / $s.Sent }
    $avg = $null; $min = $null; $max = $null; $p95 = $null; $jit = $null
    if ($n) {
      $arr = $s.Rtts.ToArray()
      $sum = 0.0; foreach ($x in $arr) { $sum += $x }; $avg = $sum / $n
      if ($n -gt 1) { $j = 0.0; for ($i = 1; $i -lt $n; $i++) { $j += [Math]::Abs($arr[$i] - $arr[$i - 1]) }; $jit = $j / ($n - 1) }
      [Array]::Sort($arr); $min = $arr[0]; $max = $arr[$n - 1]
      $p95 = $arr[[Math]::Max(0, [int][Math]::Ceiling(0.95 * $n) - 1)]
    }
    $s | Add-Member -Force -NotePropertyMembers @{ LossPct = $loss; Avg = $avg; Min = $min; Max = $max; P95 = $p95; Jitter = $jit }
  }
  @($h.Values | Sort-Object Hop)
}

# Aplica a regra: so conta perda que persiste ate o ultimo salto.
function Get-PathVerdict($stats, [double]$thr) {
  $resp = @($stats | Where-Object { $_.Sent -gt 0 -and $_.Lost -lt $_.Sent })
  $dest = $stats | Where-Object { $_.Type -eq 'destino' } | Select-Object -First 1
  $final = $null; $note = ''
  if ($dest -and $dest.Sent -gt 0 -and $dest.Lost -lt $dest.Sent) { $final = $dest }
  elseif ($resp.Count) { $final = $resp[-1]; $note = 'o servidor nao responde ICMP; vale o ultimo salto que responde' }
  if (-not $final) {
    return [pscustomobject]@{ Degraded = $false; Final = $null; Origin = $null; Prev = $null; Ignored = @(); Note = 'nenhum alvo respondeu'; Text = 'SEM DADOS: nenhum alvo respondeu' }
  }
  $persistThr = [Math]::Max(0.25, $final.LossPct * 0.4)
  $chainAll = @($resp | Where-Object { $_.Hop -le $final.Hop })
  # Salto nao confiavel: perda muito acima de TODOS os saltos seguintes = limite de taxa ICMP
  # (perda real nele apareceria tambem depois). Sai da cadeia, como se nao respondesse.
  $unreliable = @()
  $chain = New-Object System.Collections.Generic.List[object]
  for ($i = 0; $i -lt $chainAll.Count; $i++) {
    $s = $chainAll[$i]
    if ($s.Ip -ne $final.Ip) {
      $maxDown = 0.0
      for ($j = $i + 1; $j -lt $chainAll.Count; $j++) { if ($chainAll[$j].LossPct -gt $maxDown) { $maxDown = $chainAll[$j].LossPct } }
      if ($s.LossPct -ge 2 -and $s.LossPct -gt 2 * $maxDown) { $unreliable += $s; continue }
    }
    $chain.Add($s)
  }
  $degraded = $final.LossPct -ge $thr
  $origin = $null; $prev = $null
  if ($degraded) {
    $origin = $final
    for ($i = $chain.Count - 1; $i -ge 0; $i--) {
      if ($chain[$i].LossPct -ge $persistThr) { $origin = $chain[$i] } else { $prev = $chain[$i]; break }
    }
  }
  $ignored = @($unreliable)
  $between = @()
  if ($origin) { $lo = -1; if ($prev) { $lo = $prev.Hop }; $between = @($unreliable | Where-Object { $_.Hop -gt $lo -and $_.Hop -lt $origin.Hop }) }

  if (-not $degraded) {
    $text = "SEM DEGRADACAO: ultimo salto ($($final.Ip)) com $(F $final.LossPct 2)% de perda (limite $(F $thr 2)%)."
  } elseif ($origin.Type -eq 'gateway') {
    $text = "DEGRADACAO LOCAL: $(F $final.LossPct 2)% no ultimo salto e a perda ja aparece no gateway $($origin.Ip) ($(F $origin.LossPct 2)%) -> rede de casa (Wi-Fi/cabo/roteador/PC)."
  } else {
    $text = "DEGRADACAO: $(F $final.LossPct 2)% no ultimo salto; a perda passa a PERSISTIR no salto $($origin.Hop) ($(IpName $origin.Ip)) com $(F $origin.LossPct 2)%."
    if ($prev) { $text += " Ultimo salto limpo: $($prev.Hop) ($(IpName $prev.Ip), $(F $prev.LossPct 2)%) -> a perda entra entre os saltos $($prev.Hop) e $($origin.Hop)." }
    else { $text += ' Nenhum salto anterior responde limpo; nao da para isolar mais.' }
    if ($between.Count) { $text += ' Saltos no meio sem medicao confiavel (limite ICMP): ' + (($between | ForEach-Object { "$($_.Hop) $($_.Ip) $(F $_.LossPct 2)%" }) -join ', ') + '.' }
  }
  if ($note) { $text += " ($note)" }
  [pscustomobject]@{ Degraded = $degraded; Final = $final; Origin = $origin; Prev = $prev; Ignored = $ignored; Note = $note; Text = $text }
}

function New-Raid($ip, $port, $map, $sid, [datetime]$start) {
  [pscustomobject]@{
    Ip = $ip; Port = $port; Map = $map; Sid = $sid; Start = $start; End = $null
    Path = @(); Targets = @(); Report = $null
    Records = (New-Object System.Collections.Generic.List[object])
    Events  = (New-Object System.Collections.Generic.List[object])
    Game    = (New-Object System.Collections.Generic.List[object])
    Marks   = (New-Object System.Collections.Generic.List[object])
    Links   = (New-Object System.Collections.Generic.List[object])
    Clock   = $null
  }
}

function Write-RaidReport($raid, [string]$summaryFile) {
  $recs = $raid.Records
  if ($recs.Count -eq 0) { return $null }
  $end = $raid.End; if (-not $end) { $end = $recs[$recs.Count - 1].T }
  $allStats = Get-TargetStats $recs
  $stats = @($allStats | Where-Object { $_.Type -notlike 'ref_*' })
  $refStats = @($allStats | Where-Object { $_.Type -like 'ref_*' })
  $v = Get-PathVerdict $stats $LossThreshold
  $refTxt = Get-RefVerdict $allStats $LossThreshold
  $byIp = @{}; foreach ($s in $stats) { $byIp[$s.Ip] = $s }
  $sumL = New-Object System.Collections.Generic.List[string]

  $sumL.Add(('=' * 100))
  $sumL.Add("RAID  $($raid.Map)  |  servidor $($raid.Ip):$($raid.Port)  |  Sid $($raid.Sid)")
  $sumL.Add("Inicio $(Ts $raid.Start)   Fim $(Ts $end)   Duracao $([int]($end - $raid.Start).TotalMinutes) min   Segundos sondados: $(($recs | Where-Object { $_.Type -eq 'destino' }).Count)")
  $sumL.Add("Todos os horarios em ISO 8601 com fuso ($($raid.Start.ToString('zzz')))")
  if ($raid.Clock) { $sumL.Add("RELOGIO: $($raid.Clock.Text)") } else { $sumL.Add('RELOGIO: sincronizacao nao registrada nesta sessao') }
  $links = $raid.Links.ToArray()
  if (-not $links.Count) { $sumL.Add('MEIO DE CONEXAO: nao registrado') }
  else {
    $meds = @($links | ForEach-Object { $_.Medium } | Select-Object -Unique)
    if ($meds.Count -eq 1 -and $meds[0] -eq 'cabo') {
      $sumL.Add("MEIO DE CONEXAO: CABO em todas as $($links.Count) amostras (1/min) -> Wi-Fi DESCARTADO. $($links[0].Text)")
    } else {
      $sumL.Add("MEIO DE CONEXAO: $($meds -join ' + ')  ($($links.Count) amostras, 1 por minuto):")
      foreach ($k in $links) { $sumL.Add("  $(Ts $k.T)  $($k.Text)") }
    }
  }
  $sumL.Add(('=' * 100))
  $sumL.Add('')
  $sumL.Add('REGRA: roteadores de transito limitam a taxa de resposta ICMP. Perda em salto intermediario')
  $sumL.Add('SO CONTA SE PERSISTIR em todos os saltos seguintes ate o destino. O numero que vale e o do')
  $sumL.Add('ULTIMO SALTO. Saltos marcados "limite ICMP" tem perda que some depois: NAO persiga esses roteadores.')
  $sumL.Add('')
  $sumL.Add("VEREDITO DO CAMINHO: $($v.Text)")
  $sumL.Add("ULTIMA MILHA (referencias fixas): $refTxt")
  foreach ($g in $raid.Game) {
    $sumL.Add("Medido pelo proprio jogo (UDP real, porta $($raid.Port)): rtt $(F $g.Rtt 1) ms, perda $(F $g.LossPct 2)%  [fim $(Ts $g.T)]")
    if ($v.Final -and -not $v.Degraded -and $g.LossPct -ge $LossThreshold) {
      $sumL.Add('  ATENCAO: o jogo viu perda UDP mas o ICMP ate o servidor esta limpo -> possivel tratamento diferente de UDP no caminho, ou problema no servidor.')
    }
  }
  $tos = @($raid.Events | Where-Object { $_.Text -like 'JOGO_TIMEOUT*' })
  if ($tos.Count) { foreach ($e in $tos) { $sumL.Add("Evento do jogo: $(Ts $e.T)  $($e.Text)") } }
  $sumL.Add('')
  Update-Rdap (@($raid.Path | ForEach-Object { $_.Ip }) + @($allStats | ForEach-Object { $_.Ip })) 20
  $sumL.Add('CAMINHO (traceroute no inicio da raid) e medicao por salto:')
  $sumL.Add(('{0,4}  {1,-15} {2,-8} {3,6} {4,6} {5,8}  {6,6} {7,6} {8,6} {9,6} {10,6}  {11,-22} {12,-45} {13}' -f 'salto', 'ip', 'tipo', 'env', 'perd', 'perda%', 'min', 'media', 'p95', 'max', 'jitter', 'nota', 'dono (ASN / organizacao, RDAP)', 'dns reverso'))
  $rows = New-Object System.Collections.Generic.List[object]
  $gwS = $stats | Where-Object { $_.Type -eq 'gateway' } | Select-Object -First 1
  if ($gwS -and -not ($raid.Path | Where-Object { $_.Ip -eq $gwS.Ip })) { $rows.Add([pscustomobject]@{ Hop = 0; Ip = $gwS.Ip }) }
  foreach ($h in $raid.Path) { $rows.Add($h) }
  if (-not ($raid.Path | Where-Object { $_.Ip -eq $raid.Ip })) { $rows.Add([pscustomobject]@{ Hop = '?'; Ip = $raid.Ip }) }
  foreach ($h in $rows) {
    $s = $null; if ($byIp.ContainsKey($h.Ip)) { $s = $byIp[$h.Ip] }
    if (-not $s) { $sumL.Add(('{0,4}  {1,-15} {2}' -f $h.Hop, $h.Ip, ('sem resposta no traceroute (nao sondado)  ' + (Get-RdapLabel $h.Ip)).Trim())); continue }
    $nota = ''
    if ($s.Lost -eq $s.Sent) { $nota = 'nao responde ICMP' }
    elseif ($v.Ignored | Where-Object { $_.Ip -eq $s.Ip }) { $nota = 'limite ICMP - ignorar' }
    if ($v.Degraded -and $v.Origin -and $s.Hop -ge $v.Origin.Hop -and $s.Lost -lt $s.Sent -and $s.Hop -le $v.Final.Hop) { $nota = 'PERDA PERSISTE' }
    if ($v.Degraded -and $v.Origin -and $s.Ip -eq $v.Origin.Ip) { $nota = '<< ORIGEM DA PERDA' }
    if ($v.Final -and $s.Ip -eq $v.Final.Ip) { $nota = ($nota + ' [NUMERO QUE VALE]').Trim() }
    $sumL.Add(('{0,4}  {1,-15} {2,-8} {3,6} {4,6} {5,8}  {6,6} {7,6} {8,6} {9,6} {10,6}  {11,-22} {12,-45} {13}' -f $h.Hop, $s.Ip, $s.Type, $s.Sent, $s.Lost, (F $s.LossPct 2), (F $s.Min 0), (F $s.Avg 1), (F $s.P95 0), (F $s.Max 0), (F $s.Jitter 1), $nota, (Get-RdapLabel $s.Ip), (Get-Rdns $s.Ip)))
  }

  $sumL.Add('')
  $sumL.Add('FRONTEIRAS ENTRE REDES no caminho (dono de cada IP via RDAP; onde uma rede termina e a proxima comeca):')
  foreach ($x in (Get-AsBoundaries $raid.Path)) { $sumL.Add($x) }
  $sumL.Add('')
  $sumL.Add('REFERENCIAS FIXAS (sondadas sempre, 1x/s): trecho PC -> gateway -> provedor -> internet')
  $sumL.Add(('{0,-15} {1,-13} {2,6} {3,6} {4,8}  {5,6} {6,6} {7,6} {8,6}  {9}' -f 'ip', 'tipo', 'env', 'perd', 'perda%', 'min', 'media', 'p95', 'max', 'dono (RDAP)'))
  foreach ($s in @(@($stats | Where-Object { $_.Type -eq 'gateway' }) + $refStats)) {
    $sumL.Add(('{0,-15} {1,-13} {2,6} {3,6} {4,8}  {5,6} {6,6} {7,6} {8,6}  {9}' -f $s.Ip, $s.Type, $s.Sent, $s.Lost, (F $s.LossPct 2), (F $s.Min 0), (F $s.Avg 1), (F $s.P95 0), (F $s.Max 0), (Get-RdapLabel $s.Ip)))
  }
  $sumL.Add("LEITURA: $refTxt")

  if ($v.Final) {
    $sumL.Add('')
    $sumL.Add("LINHA DO TEMPO por minuto (<< = perda >= 2% no ultimo salto $($v.Final.Ip)):")
    $sumL.Add(('  {0,-22} {1,9} {2,8} {3,8} {4,9} {5,10}' -f 'minuto', 'ultimo%', 'media', 'max', 'gateway%', 'provedor%'))
    foreach ($grp in ($recs | Group-Object { TsMin $_.T })) {
      $st = Get-TargetStats $grp.Group
      $fs = $st | Where-Object { $_.Ip -eq $v.Final.Ip } | Select-Object -First 1
      if (-not $fs) { continue }
      $gs = $st | Where-Object { $_.Type -eq 'gateway' } | Select-Object -First 1
      $ps = @($st | Where-Object { $_.Type -eq 'ref_provedor' -and $_.Lost -lt $_.Sent })
      $pmin = $null; if ($ps.Count) { $pmin = ($ps | Measure-Object LossPct -Minimum).Minimum }
      $gl = $null; if ($gs) { $gl = $gs.LossPct }
      $flag = ''; if ($fs.LossPct -ge 2) { $flag = '<<' }
      $sumL.Add(('  {0,-22} {1,9} {2,8} {3,8} {4,9} {5,10}  {6}' -f $grp.Name, (F $fs.LossPct 1), (F $fs.Avg 1), (F $fs.Max 0), (F $gl 1), (F $pmin 1), $flag))
    }
  }

  $sumL.Add('')
  $sumL.Add('MARCAS DE TRAVAMENTO (janela de 15 s antes ate 5 s depois de cada marca):')
  $marks = @($raid.Marks | Where-Object { $_.T -ge $raid.Start.AddSeconds(-5) -and $_.T -le $end.AddSeconds(5) } | Sort-Object T)
  if (-not $marks.Count) { $sumL.Add('  (nenhuma marca nesta raid)') }
  foreach ($m in $marks) {
    $a = $m.T.AddSeconds(-15); $b = $m.T.AddSeconds(5)
    $wr = @($recs | Where-Object { $_.T -ge $a -and $_.T -le $b })
    $nt = ''; if ($m.Note) { $nt = " ($($m.Note))" }
    if (-not $wr.Count) { $sumL.Add("  $(Ts $m.T)$nt : sem medicoes nessa janela"); continue }
    $wsAll = Get-TargetStats $wr
    $ws = @($wsAll | Where-Object { $_.Type -notlike 'ref_*' })
    $wv = Get-PathVerdict $ws $LossThreshold
    $sumL.Add("  $(Ts $m.T)$nt : $($wv.Text)")
    if ($wv.Final) { $sumL.Add("      ultimo salto na janela: perda $(F $wv.Final.LossPct 1)%, rtt medio $(F $wv.Final.Avg 1) ms, max $(F $wv.Final.Max 0) ms") }
    $sumL.Add("      referencias na janela: $(Get-RefVerdict $wsAll $LossThreshold)")
    $near = @($raid.Events | Where-Object { $_.Text -like 'JOGO_*' -and $_.T -ge $m.T.AddSeconds(-30) -and $_.T -le $m.T.AddSeconds(10) })
    foreach ($e in $near) { $sumL.Add("      evento do jogo perto: $(Ts $e.T) $($e.Text)") }
  }

  $name = 'relatorio_{0}_{1}_{2}.txt' -f $raid.Start.ToString('yyyy-MM-dd_HH-mm-ss'), ($raid.Map -replace '[^\w\.-]', '_'), $raid.Ip
  $path = Join-Path $OutDir $name
  [System.IO.File]::WriteAllLines($path, $sumL, (New-Object System.Text.UTF8Encoding($true)))
  $raid.Report = $path

  $gameTxt = ''
  if ($raid.Game.Count) { $gameTxt = " | jogo(UDP) perda $(F $raid.Game[-1].LossPct 2)% rtt $(F $raid.Game[-1].Rtt 0) ms" }
  $finalTxt = 'sem dados'
  if ($v.Final) { $finalTxt = "ultimo salto perda $(F $v.Final.LossPct 2)% rtt $(F $v.Final.Avg 0) ms" }
  $where = 'OK'
  if ($v.Degraded) {
    if ($v.Origin.Type -eq 'gateway') { $where = "DEGRADADO - LOCAL (gateway $($v.Origin.Ip))" }
    else { $where = "DEGRADADO - persiste a partir do salto $($v.Origin.Hop) ($($v.Origin.Ip))" }
  }
  $med = 'meio ?'
  if ($raid.Links.Count) { $med = 'meio ' + ((@($raid.Links | ForEach-Object { $_.Medium } | Select-Object -Unique)) -join '+') }
  $refShort = ($refTxt -split '  -> ', 2)[-1].Trim()
  $line = '{0} | {1,-12} | {2,-28} | {3,-15} | {4}{5} | {6} | {7} | ultima milha: {8} | {9}' -f (TsMin $raid.Start), $raid.Map, $raid.Sid, $raid.Ip, $finalTxt, $gameTxt, $where, $med, $refShort, $name
  if ($summaryFile) { [System.IO.File]::AppendAllText($summaryFile, $line + "`r`n", (New-Object System.Text.UTF8Encoding($true))) }
  $line
}

# ================================================================ modo HISTORICO (so logs do jogo)
if ($Historico) {
  $dirs = @(Get-ChildItem -LiteralPath $LogsDir -Directory -Filter 'log_*' -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $Desde } | Sort-Object CreationTime)
  $out = New-Object System.Collections.Generic.List[object]
  foreach ($d in $dirs) {
    $cur = $null
    foreach ($e in (Read-GameEvents $d.FullName)) {
      switch ($e.Kind) {
        'start' {
          $cur = [pscustomobject]@{ Inicio = $e.T; Fim = $null; Mapa = $e.Map; Sid = $e.Sid; Servidor = "$($e.Ip):$($e.Port)"; Ip = $e.Ip; RttJogo = $null; PerdaJogoPct = $null; Timeouts = 0; TimeoutsEm = '' }
          $out.Add($cur)
        }
        'timeout' { if ($cur -and $e.Ip -eq $cur.Ip) { $cur.Timeouts++; $cur.TimeoutsEm = ($cur.TimeoutsEm + ' ' + $e.T.ToString('HH:mm:ss')).Trim() } }
        'stats'   { if ($cur -and $e.Ip -eq $cur.Ip) { $cur.Fim = $e.T; $cur.RttJogo = (F $e.Rtt 1); $cur.PerdaJogoPct = (F $e.LossPct 3); $cur = $null } }
      }
    }
  }
  $csv = Join-Path $OutDir 'historico_jogo.csv'
  $out | Select-Object @{n = 'Inicio'; e = { Ts $_.Inicio } }, @{n = 'Fim'; e = { if ($_.Fim) { Ts $_.Fim } } }, Mapa, Sid, Servidor, RttJogo, PerdaJogoPct, Timeouts, TimeoutsEm | Export-Csv -LiteralPath $csv -NoTypeInformation -Encoding UTF8
  $out | Select-Object @{n = 'Inicio'; e = { $_.Inicio.ToString('dd/MM HH:mm') } }, @{n = 'Fim'; e = { if ($_.Fim) { $_.Fim.ToString('HH:mm') } } }, Mapa, Sid, Servidor, RttJogo, PerdaJogoPct, Timeouts, TimeoutsEm | Format-Table -AutoSize | Out-String -Width 220 | Write-Host
  Write-Host "Perda e RTT acima sao os medidos pelo proprio jogo (media da conexao inteira, UDP real)."
  Write-Host "CSV: $csv"
  return
}

# ================================================================ modo REPORT (refaz relatorios de um CSV)
if ($Report) {
  $rows = Import-Csv -LiteralPath $Report
  $raids = New-Object System.Collections.Generic.List[object]
  $cur = $null
  $sessClock = $null
  foreach ($row in $rows) {
    $t = Parse-Iso $row.timestamp
    if ($row.tipo -eq 'evento') {
      $ev = $row.evento
      if ($ev -like 'RELOGIO *') { $sessClock = [pscustomobject]@{ T = $t; Text = $ev.Substring(8) }; if ($cur) { $cur.Clock = $sessClock }; continue }
      if ($ev -like 'INICIO_RAID*') { $cur = New-Raid $row.servidor_ip $row.servidor_porta $row.mapa $row.raid_sid $t; $cur.Clock = $sessClock; $raids.Add($cur); continue }
      if (-not $cur) { continue }
      if ($ev -like 'CAMINHO *') {
        $cur.Path = @(($ev.Substring(8) -split ';') | Where-Object { $_ } | ForEach-Object { $p = $_ -split '='; [pscustomobject]@{ Hop = [int]$p[0]; Ip = $p[1] } })
      } elseif ($ev -like 'CONEXAO *') {
        $txt = $ev.Substring(8)
        $cur.Links.Add([pscustomobject]@{ T = $t; Medium = ($txt -split '\|')[0].Trim(); Text = $txt })
      } elseif ($ev -match "^MARCA ($reIso) ?(.*)$") {
        $cur.Marks.Add([pscustomobject]@{ T = (Parse-Iso $Matches[1]); Note = $Matches[2] })
      } elseif ($ev -match '^JOGO_STATS rtt=([\d\.]+) perda=([\d\.]+)') {
        $cur.Game.Add([pscustomobject]@{ T = $t; Rtt = (Parse-D $Matches[1]); LossPct = (Parse-D $Matches[2]) })
        $cur.Events.Add([pscustomobject]@{ T = $t; Text = $ev })
      } elseif ($ev -like 'FIM_RAID*') { $cur.End = $t; $cur = $null }
      else { $cur.Events.Add([pscustomobject]@{ T = $t; Text = $ev }) }
      continue
    }
    if ($cur -and $row.em_raid -eq '1') {
      $rtt = $null; if ($row.rtt_ms) { $rtt = Parse-D $row.rtt_ms }
      $hop = -1; if ($row.salto -match '^-?\d+$') { $hop = [int]$row.salto }
      $cur.Records.Add([pscustomobject]@{ T = $t; Hop = $hop; Ip = $row.ip; Type = $row.tipo; Ok = ($row.perdido -eq '0'); Rtt = $rtt })
    }
  }
  $sum = Join-Path $OutDir ('resumo_' + [IO.Path]::GetFileNameWithoutExtension($Report) + '.txt')
  if (Test-Path -LiteralPath $sum) { Remove-Item -LiteralPath $sum }
  foreach ($r in $raids) { $l = Write-RaidReport $r $sum; if ($l) { Write-Host $l } }
  Write-Host "Resumo: $sum"
  return
}

# ================================================================ modo AO VIVO
$stamp = Get-Date -Format 'yyyy-MM-dd_HH-mm'
$csvPath = Join-Path $OutDir ('netmon_{0}.csv' -f $stamp)
$SummaryFile = Join-Path $OutDir ('resumo_netmon_{0}.txt' -f $stamp)
$WebDir = Join-Path $PSScriptRoot 'web'
$script:w = New-Object System.IO.StreamWriter($csvPath, $false, (New-Object System.Text.UTF8Encoding($false)))
$script:w.AutoFlush = $true
$script:w.WriteLine('timestamp,em_raid,raid_sid,mapa,servidor_ip,servidor_porta,salto,tipo,ip,rtt_ms,perdido,perda_60s_pct,evento')

$script:raid = $null
$script:lastRaid = $null
$script:win = @{}       # ip -> ultimas 60 amostras (perdido sim/nao)
$script:hist = @{}      # ip -> ultimas 120 amostras de rtt (-1 = perdido), para o painel web
$script:sessAgg = @{}   # ip -> totais da sessao inteira
$script:gw = Get-Gateway
$script:pendingDisc = $null
$script:sessionLines = New-Object System.Collections.Generic.List[string]
$script:recent = New-Object System.Collections.Generic.List[object]
$script:clock = $null
$script:link = $null
$script:http = $null
$script:httpTask = $null
$gameRunning = $false

$script:refs = @(
  @($RefProvedor | Where-Object { $_ } | ForEach-Object { [pscustomobject]@{ Hop = -1; Ip = $_; Type = 'ref_provedor' } }) +
  @($RefExterno | Where-Object { $_ } | ForEach-Object { [pscustomobject]@{ Hop = -1; Ip = $_; Type = 'ref_externo' } })
)

function Write-Row([datetime]$t, $hop, $type, $ip, $rtt, $lost, $loss60, [string]$ev) {
  $r = $script:raid
  $inR = '0'; $sid = ''; $map = ''; $sip = ''; $sport = ''
  if ($r) { $inR = '1'; $sid = $r.Sid; $map = $r.Map; $sip = $r.Ip; $sport = $r.Port }
  $lostTxt = ''; if ($null -ne $lost) { if ($lost) { $lostTxt = '1' } else { $lostTxt = '0' } }
  $f = @((Ts $t), $inR, $sid, $map, $sip, $sport, $hop, $type, $ip, (F $rtt 0), $lostTxt, (F $loss60 1), ($ev -replace ',', ';'))
  $script:w.WriteLine(($f -join ','))
}

function Write-Event([string]$text, $t) {
  if (-not $t) { $t = Get-Date }
  Write-Row $t '-' 'evento' '' $null $null $null $text
  if ($script:raid) { $script:raid.Events.Add([pscustomobject]@{ T = $t; Text = $text }) }
  $script:recent.Add([pscustomobject]@{ t = (Ts $t); texto = $text })
  while ($script:recent.Count -gt 40) { $script:recent.RemoveAt(0) }
}

function Push-Win([string]$ip, [bool]$lost) {
  if (-not $script:win.ContainsKey($ip)) { $script:win[$ip] = New-Object 'System.Collections.Generic.Queue[bool]' }
  $q = $script:win[$ip]; $q.Enqueue($lost)
  while ($q.Count -gt 60) { [void]$q.Dequeue() }
  $c = 0; foreach ($x in $q) { if ($x) { $c++ } }
  100.0 * $c / $q.Count
}

function Push-Hist([string]$ip, $rtt, [bool]$lost) {
  if (-not $script:hist.ContainsKey($ip)) { $script:hist[$ip] = New-Object 'System.Collections.Generic.Queue[double]' }
  $v = -1.0; if (-not $lost -and $null -ne $rtt) { $v = [double]$rtt }
  $q = $script:hist[$ip]; $q.Enqueue($v)
  while ($q.Count -gt 120) { [void]$q.Dequeue() }
}

function Add-SessAgg($tg, [bool]$lost) {
  if (-not $script:sessAgg.ContainsKey($tg.Ip)) { $script:sessAgg[$tg.Ip] = [pscustomobject]@{ Hop = $tg.Hop; Ip = $tg.Ip; Type = $tg.Type; Sent = 0; Lost = 0; LossPct = 0.0 } }
  $a = $script:sessAgg[$tg.Ip]; $a.Sent++; if ($lost) { $a.Lost++ }
  $a.LossPct = 100.0 * $a.Lost / $a.Sent
}

# Alvos desta rodada: caminho da raid (ou so o gateway fora de raid) + referencias fixas, sempre.
function Get-CurrentTargets {
  $base = @()
  if ($script:raid) { $base = @($script:raid.Targets) }
  elseif ($script:gw) { $base = @([pscustomobject]@{ Hop = 0; Ip = $script:gw; Type = 'gateway' }) }
  $seen = @{}; foreach ($b in $base) { $seen[$b.Ip] = $true }
  , @($base + @($script:refs | Where-Object { -not $seen.ContainsKey($_.Ip) }))
}

# Estatisticas da janela de 60 s, no formato que Get-PathVerdict / Get-RefVerdict usam.
function Get-LiveStats {
  $out = New-Object System.Collections.Generic.List[object]
  foreach ($tg in (Get-CurrentTargets)) {
    $q = $null; if ($script:win.ContainsKey($tg.Ip)) { $q = $script:win[$tg.Ip] }
    $sent = 0; $lost = 0
    if ($q) { $sent = $q.Count; foreach ($x in $q) { if ($x) { $lost++ } } }
    $lp = $null; if ($sent) { $lp = 100.0 * $lost / $sent }
    $out.Add([pscustomobject]@{ Hop = $tg.Hop; Ip = $tg.Ip; Type = $tg.Type; Sent = $sent; Lost = $lost; LossPct = $lp })
  }
  , $out.ToArray()
}

function Sample-Link {
  $k = Get-LinkInfo
  $script:link = $k
  Write-Event ('CONEXAO ' + $k.Text)
  if ($script:raid) { $script:raid.Links.Add($k) }
}

function Start-Raid($ip, $port, $map, $sid, [datetime]$t, [string]$why = '') {
  if ($script:raid) { Finish-Raid 'nova raid sem desconexao registrada' }
  $script:raid = New-Raid $ip $port $map $sid $t
  $script:raid.Clock = $script:clock
  foreach ($k in @($script:win.Keys)) { if (-not ($script:refs | Where-Object { $_.Ip -eq $k })) { $script:win.Remove($k) } }
  Write-Host ''
  Write-Host ("[{0}] RAID DETECTADA {1}  servidor {2}:{3}  Sid {4} {5}" -f (Get-Date -Format 'HH:mm:ss'), $map, $ip, $port, $sid, $why) -ForegroundColor Cyan
  Write-Event "INICIO_RAID $map $($ip):$port $why".Trim() $t
  $script:gw = Get-Gateway
  Write-Host '  traceroute...' -NoNewline
  $path = Invoke-Trace $ip $MaxHops
  $script:raid.Path = $path
  Write-Event ('CAMINHO ' + (($path | ForEach-Object { "$($_.Hop)=$($_.Ip)" }) -join ';'))
  $targets = New-Object System.Collections.Generic.List[object]
  $seen = @{}
  if ($script:gw) {
    $gh = 0; $inPath = $path | Where-Object { $_.Ip -eq $script:gw } | Select-Object -First 1
    if ($inPath) { $gh = $inPath.Hop }
    $targets.Add([pscustomobject]@{ Hop = $gh; Ip = $script:gw; Type = 'gateway' }); $seen[$script:gw] = $true
  }
  foreach ($h in $path) {
    if ($h.Ip -ne '*' -and $h.Ip -ne $ip -and -not $seen.ContainsKey($h.Ip)) { $targets.Add([pscustomobject]@{ Hop = $h.Hop; Ip = $h.Ip; Type = 'salto' }); $seen[$h.Ip] = $true }
  }
  $dh = 1
  if ($path.Count) { $dh = $path[-1].Hop; if ($path[-1].Ip -ne $ip) { $dh++ } }
  $targets.Add([pscustomobject]@{ Hop = $dh; Ip = $ip; Type = 'destino' })
  $script:raid.Targets = $targets.ToArray()
  Write-Host (" {0} saltos, {1} alvos do caminho + {2} referencias fixas, 1x/s" -f $path.Count, $targets.Count, $script:refs.Count)
  Update-Rdap (@($path | ForEach-Object { $_.Ip }) + @($script:refs | ForEach-Object { $_.Ip })) 20
  foreach ($h in $path) { Write-Host ("   {0,2}  {1,-15} {2}" -f $h.Hop, $h.Ip, (Get-RdapLabel $h.Ip)) -ForegroundColor DarkGray }
  Sample-Link
}

function Finish-Raid([string]$why) {
  $r = $script:raid
  if (-not $r) { return }
  $r.End = Get-Date
  Write-Event "FIM_RAID ($why)"
  $script:raid = $null; $script:pendingDisc = $null
  $line = Write-RaidReport $r $SummaryFile
  $script:lastRaid = $r
  if ($line) {
    $script:sessionLines.Add($line)
    $color = 'Green'; if ($line -like '*DEGRADADO*') { $color = 'Yellow' }
    Write-Host ("[{0}] FIM DA RAID ({1})" -f (Get-Date -Format 'HH:mm:ss'), $why)
    Write-Host "  $line" -ForegroundColor $color
    Write-Host "  relatorio: $($r.Report)"
  }
}

function Handle-GameEvent($e) {
  switch ($e.Kind) {
    'start'   { Start-Raid $e.Ip $e.Port $e.Map $e.Sid $e.T }
    'timeout' { if ($script:raid -and $e.Ip -eq $script:raid.Ip) { Write-Event "JOGO_TIMEOUT $($e.Text)" $e.T; Write-Host ("[{0}] jogo registrou TIMEOUT: {1}" -f $e.T.ToString('HH:mm:ss'), $e.Text) -ForegroundColor Red } }
    'disc'    { if ($script:raid -and $e.Ip -eq $script:raid.Ip) { $script:pendingDisc = Get-Date } }
    'stats'   {
      if ($script:raid -and $e.Ip -eq $script:raid.Ip) {
        $script:raid.Game.Add([pscustomobject]@{ T = $e.T; Rtt = $e.Rtt; LossPct = $e.LossPct })
        Write-Event ("JOGO_STATS rtt={0} perda={1} enviados={2} recebidos={3}" -f (F $e.Rtt 1), (F $e.LossPct 3), $e.Sent, $e.Recv) $e.T
        Finish-Raid 'desconectou do servidor'
      }
    }
  }
}

function Read-Marks {
  if (-not (Test-Path -LiteralPath $MarksFile)) { return }
  foreach ($line in (Read-NewLines $MarksFile)) {
    if ($line -notmatch "^($reIso)\|?(.*)$") { continue }
    $m = [pscustomobject]@{ T = (Parse-Iso $Matches[1]); Note = $Matches[2].Trim() }
    Write-Host ("[{0}] MARCA de travamento em {1} {2}" -f (Get-Date -Format 'HH:mm:ss'), $m.T.ToString('HH:mm:ss'), $m.Note) -ForegroundColor Magenta
    Write-Event ("MARCA {0} {1}" -f (Ts $m.T), $m.Note).Trim()
    if ($script:raid) { $script:raid.Marks.Add($m) }
    elseif ($script:lastRaid -and $m.T -le $script:lastRaid.End.AddSeconds(5)) {
      # marca retroativa logo depois de morrer/sair: refaz o relatorio da ultima raid
      $script:lastRaid.Marks.Add($m)
      [void](Write-RaidReport $script:lastRaid $null)
      Write-Host "  marca adicionada ao relatorio da raid anterior: $($script:lastRaid.Report)"
    }
  }
}

function Test-GameRunning { [bool](Get-Process -Name 'EscapeFromTarkov' -ErrorAction SilentlyContinue) }

# ---------------------------------------------------------------- painel web (somente localhost)
function Start-Web {
  if ($WebPort -le 0) { return }
  try {
    $h = New-Object System.Net.HttpListener
    $h.Prefixes.Add("http://localhost:$WebPort/")
    $h.Start()
    $script:http = $h
    $script:httpTask = $h.GetContextAsync()
    Write-Host "  painel web   : http://localhost:$WebPort/" -ForegroundColor Green
    if (-not $NoBrowser) { try { Start-Process "http://localhost:$WebPort/" } catch {} }
  } catch {
    $script:http = $null
    Write-Host "  painel web   : nao iniciou ($($_.Exception.Message)); o monitor segue normalmente" -ForegroundColor Yellow
  }
}

function Send-Bytes($ctx, [byte[]]$b, [string]$ct, [int]$code = 200) {
  $r = $ctx.Response
  $r.StatusCode = $code; $r.ContentType = $ct; $r.Headers['Cache-Control'] = 'no-store'
  $r.ContentLength64 = $b.Length
  $r.OutputStream.Write($b, 0, $b.Length)
  $r.OutputStream.Close()
}
function Send-Text($ctx, [string]$s, [int]$code) { Send-Bytes $ctx ([System.Text.Encoding]::UTF8.GetBytes($s)) 'text/plain; charset=utf-8' $code }

function Get-WebState {
  $script:noDns = $true   # nunca travar o painel esperando DNS reverso
  try {
    $r = $script:raid
    $st = Get-LiveStats
    $alvos = New-Object System.Collections.Generic.List[object]
    foreach ($s in $st) {
      $h = @(); if ($script:hist.ContainsKey($s.Ip)) { $h = @($script:hist[$s.Ip].ToArray()) }
      $last = $null; if ($h.Count -and $h[-1] -ge 0) { $last = $h[-1] }
      $alvos.Add([pscustomobject]@{ salto = $s.Hop; ip = $s.Ip; tipo = $s.Type; dono = (Get-RdapLabel $s.Ip); rtt = $last; perda60 = $s.LossPct; env = $s.Sent; hist = $h })
    }
    $ver = $null; $raidObj = $null
    if ($r) {
      $ver = (Get-PathVerdict @($st | Where-Object { $_.Type -notlike 'ref_*' -and $_.Sent -gt 0 }) $LossThreshold).Text
      $raidObj = [pscustomobject]@{ mapa = $r.Map; ip = $r.Ip; porta = $r.Port; sid = $r.Sid; inicio = (Ts $r.Start); marcas = $r.Marks.Count; caminho = @($r.Path | ForEach-Object { [pscustomobject]@{ salto = $_.Hop; ip = $_.Ip } }) }
    }
    $clk = $null; if ($script:clock) { $clk = $script:clock.Text }
    $lnk = $null; $med = $null; if ($script:link) { $lnk = $script:link.Text; $med = $script:link.Medium }
    [pscustomobject]@{
      agora = (Ts (Get-Date)); emRaid = [bool]$r; jogoAberto = $gameRunning; raid = $raidObj
      alvos = $alvos.ToArray(); veredito = $ver; ultimaMilha = (Get-RefVerdict $st $LossThreshold)
      conexao = $lnk; meio = $med; relogio = $clk; limite = $LossThreshold
      eventos = @($script:recent.ToArray()); raids = @($script:sessionLines.ToArray()); csv = $csvPath
    }
  } finally { $script:noDns = $false }
}

function Handle-Http($ctx) {
  $req = $ctx.Request; $p = $req.Url.AbsolutePath
  if ($req.HttpMethod -eq 'GET' -and ($p -eq '/' -or $p -eq '/index.html')) {
    $f = Join-Path $WebDir 'index.html'
    if (Test-Path -LiteralPath $f) { Send-Bytes $ctx ([System.IO.File]::ReadAllBytes($f)) 'text/html; charset=utf-8' }
    else { Send-Text $ctx 'web\index.html nao encontrado' 404 }
    return
  }
  if ($req.HttpMethod -eq 'GET' -and $p -eq '/api/estado') {
    $json = (Get-WebState) | ConvertTo-Json -Depth 6 -Compress
    Send-Bytes $ctx ([System.Text.Encoding]::UTF8.GetBytes($json)) 'application/json; charset=utf-8'
    return
  }
  if ($req.HttpMethod -eq 'POST' -and $p -eq '/api/marca') {
    if ($req.Headers['X-NetMon'] -ne '1') { Send-Text $ctx 'proibido' 403; return }
    $ago = 0; [void][int]::TryParse("$($req.QueryString['ago'])", [ref]$ago)
    $ago = [Math]::Max(0, [Math]::Min(600, $ago))
    $nota = ('web ' + ("$($req.QueryString['nota'])" -replace '[\r\n|,]', ' ')).Trim()
    $t = (Get-Date).AddSeconds(-$ago)
    [System.IO.File]::AppendAllText($MarksFile, (Ts $t) + '|' + $nota + "`r`n")
    Send-Bytes $ctx ([System.Text.Encoding]::UTF8.GetBytes((@{ ok = $true; t = (Ts $t) } | ConvertTo-Json -Compress))) 'application/json; charset=utf-8'
    return
  }
  Send-Text $ctx 'nao encontrado' 404
}

# Atende os pedidos pendentes sem bloquear (chamado varias vezes por segundo no laco principal).
function Serve-Web {
  if (-not $script:http) { return }
  $n = 0
  while ($script:httpTask -and $script:httpTask.IsCompleted -and $n -lt 20) {
    $n++
    $ctx = $null
    try { $ctx = $script:httpTask.Result } catch {}
    try { $script:httpTask = $script:http.GetContextAsync() } catch { $script:http = $null; return }
    if ($ctx) {
      try { Handle-Http $ctx }
      catch { try { $ctx.Response.StatusCode = 500; $ctx.Response.Close() } catch {} }
    }
  }
}

# ---------------------------------------------------------------- inicio
# Desliga o "modo de selecao" (QuickEdit) do console: um clique na janela congelaria o processo
# inteiro (medicao e painel web) ate alguem apertar Esc/Enter.
try {
  Add-Type -Namespace NetMon -Name Con -MemberDefinition @"
[DllImport("kernel32.dll")] public static extern IntPtr GetStdHandle(int h);
[DllImport("kernel32.dll")] public static extern bool GetConsoleMode(IntPtr h, out uint m);
[DllImport("kernel32.dll")] public static extern bool SetConsoleMode(IntPtr h, uint m);
"@
  $hIn = [NetMon.Con]::GetStdHandle(-10); $mode = 0
  if ([NetMon.Con]::GetConsoleMode($hIn, [ref]$mode)) { [void][NetMon.Con]::SetConsoleMode($hIn, (($mode -band (-bnot 0x40)) -bor 0x80)) }
} catch {}
# marcas antigas nao contam: posiciona no fim do arquivo
if (Test-Path -LiteralPath $MarksFile) { [void](Read-NewLines $MarksFile) }

Write-Host "Tarkov NetMon - monitor passivo (sem tocar no processo do jogo)" -ForegroundColor White
Write-Host "  logs do jogo : $LogsDir"
Write-Host "  CSV          : $csvPath"
Write-Host "  resumo       : $SummaryFile"
Write-Host "  gateway      : $($script:gw)"
Write-Host "  referencias  : provedor $($RefProvedor -join ', ') | externo $($RefExterno -join ', ')"
Write-Host "  marcas       : $MarksFile  (use marcar.cmd ou o painel web)"
Write-Host '  sincronizando relogio...'
$script:clock = Invoke-TimeSync
Write-Event ('RELOGIO ' + $script:clock.Text)
$clr = 'Gray'; if ($script:clock.Result -ne 'OK') { $clr = 'Yellow' }
Write-Host "  relogio      : $($script:clock.Text)" -ForegroundColor $clr
Sample-Link
Write-Host "  conexao      : $($script:link.Text)"
Update-Rdap (@($script:refs | ForEach-Object { $_.Ip }) + @($script:gw)) 15
Start-Web
Write-Host '  Ctrl+C para encerrar (fecha a raid aberta e gera o resumo).'

$curDir = $null
$lastDirCheck = [datetime]::MinValue
$lastProcCheck = [datetime]::MinValue
$lastGwCheck = Get-Date
$lastStatus = Get-Date
$lastLink = Get-Date
$goneSince = $null
$testEnd = $null

try {
  if ($TestTarget) {
    Start-Raid $TestTarget 0 'TESTE' ('teste-' + (Get-Date -Format 'HHmmss')) (Get-Date) '(modo teste)'
    $testEnd = (Get-Date).AddSeconds($TestSeconds)
  }

  while ($true) {
    $tick = Get-Date

    if (-not $TestTarget) {
      # pasta de log atual do jogo (muda quando o jogo reinicia)
      if (($tick - $lastDirCheck).TotalSeconds -ge 5) {
        $lastDirCheck = $tick
        $d = Get-LatestLogDir
        if ($d -and ($null -eq $curDir -or $d.FullName -ne $curDir)) {
          $first = ($null -eq $curDir)
          $curDir = $d.FullName
          Write-Host "  pasta de log do jogo: $($d.Name)" -ForegroundColor DarkGray
          if ($first) {
            # replay silencioso: descobre se ja estamos dentro de uma raid
            $open = $null
            foreach ($e in (Read-GameEvents $curDir)) {
              if ($e.Kind -eq 'start') { $open = $e }
              elseif (($e.Kind -eq 'stats' -or $e.Kind -eq 'disc') -and $open -and $e.Ip -eq $open.Ip) { $open = $null }
            }
            if ($open -and (Test-GameRunning)) { Start-Raid $open.Ip $open.Port $open.Map $open.Sid $open.T '(monitor iniciado com a raid em andamento)' }
          }
        }
      }
      if ($curDir) { foreach ($e in (Read-GameEvents $curDir)) { Handle-GameEvent $e } }

      if (($tick - $lastProcCheck).TotalSeconds -ge 5) {
        $lastProcCheck = $tick
        $gameRunning = Test-GameRunning
        if ($gameRunning) { $goneSince = $null } elseif (-not $goneSince) { $goneSince = $tick }
        if ($script:raid -and $goneSince -and ($tick - $goneSince).TotalSeconds -ge 10) { Finish-Raid 'jogo fechado' }
      }
      if ($script:raid -and $script:pendingDisc -and ($tick - $script:pendingDisc).TotalSeconds -ge 5) { Finish-Raid 'desconectou do servidor' }
    } elseif ($tick -ge $testEnd) {
      Finish-Raid 'fim do teste'
      break
    }

    Read-Marks

    if (($tick - $lastGwCheck).TotalSeconds -ge 60 -and -not $script:raid) { $script:gw = Get-Gateway; $lastGwCheck = $tick }
    if (($tick - $lastLink).TotalSeconds -ge 60) { Sample-Link; $lastLink = $tick }

    # ---- sondagem paralela: caminho da raid (ou gateway) + referencias fixas
    $targets = Get-CurrentTargets
    if ($targets.Count) {
      $now = Get-Date
      $res = Invoke-ProbeRound $targets
      for ($i = 0; $i -lt $targets.Count; $i++) {
        $tg = $targets[$i]; $x = $res[$i]; $lost = (-not $x.Ok)
        $l60 = Push-Win $tg.Ip $lost
        Push-Hist $tg.Ip $x.Rtt $lost
        Add-SessAgg $tg $lost
        $hopTxt = $tg.Hop; if ($tg.Hop -lt 0) { $hopTxt = 'ref' }
        Write-Row $now $hopTxt $tg.Type $tg.Ip $x.Rtt $lost $l60 ''
        if ($script:raid) { $script:raid.Records.Add([pscustomobject]@{ T = $now; Hop = $tg.Hop; Ip = $tg.Ip; Type = $tg.Type; Ok = $x.Ok; Rtt = $x.Rtt }) }
      }
      if (($now - $lastStatus).TotalSeconds -ge 30) {
        $lastStatus = $now
        $script:noDns = $true
        try {
          $ls = Get-LiveStats
          $refv = (Get-RefVerdict $ls $LossThreshold)
          if ($script:raid) {
            $ds = $ls | Where-Object { $_.Type -eq 'destino' } | Select-Object -First 1
            $di = [Array]::IndexOf($targets, ($targets | Where-Object { $_.Type -eq 'destino' } | Select-Object -First 1))
            Write-Host ("[{0}] {1} {2} | destino: perda 60s {3}%  rtt {4} ms" -f $now.ToString('HH:mm:ss'), $script:raid.Map, $script:raid.Ip, (F $ds.LossPct 1), (F $res[$di].Rtt 0))
          }
          Write-Host ("[{0}] referencias 60s: {1}" -f $now.ToString('HH:mm:ss'), $refv) -ForegroundColor DarkGray
        } finally { $script:noDns = $false }
      }
    }

    # espera ate completar 1 s, atendendo o painel web enquanto isso
    do {
      Serve-Web
      $el = ((Get-Date) - $tick).TotalMilliseconds
      if ($el -lt 1000) { Start-Sleep -Milliseconds ([int][Math]::Min(50, 1000 - $el)) }
    } while ($el -lt 1000)
  }
} finally {
  if ($script:raid) { Finish-Raid 'monitor encerrado' }
  $sumL = New-Object System.Collections.Generic.List[string]
  $sumL.Add('')
  $sumL.Add("REFERENCIAS FIXAS - SESSAO INTEIRA (dentro e fora de raid), ate $(Ts (Get-Date)):")
  $agg = @($script:sessAgg.Values | Where-Object { $_.Type -eq 'gateway' -or $_.Type -like 'ref_*' })
  foreach ($a in $agg) { $sumL.Add(('  {0,-15} {1,-13} enviados {2,7}  perdidos {3,6}  perda {4,7}%' -f $a.Ip, $a.Type, $a.Sent, $a.Lost, (F $a.LossPct 3))) }
  $script:noDns = $true
  if ($agg.Count) { $sumL.Add("  LEITURA: $(Get-RefVerdict $agg $LossThreshold)") }
  if ($script:clock) { $sumL.Add("  RELOGIO: $($script:clock.Text)") }
  try { [System.IO.File]::AppendAllText($SummaryFile, (($sumL -join "`r`n") + "`r`n"), (New-Object System.Text.UTF8Encoding($true))) } catch {}
  if ($script:http) { try { $script:http.Stop(); $script:http.Close() } catch {} }
  if ($script:w) { $script:w.Dispose() }
  Write-Host ''
  Write-Host '================ RESUMO DESTA SESSAO ================' -ForegroundColor White
  if ($script:sessionLines.Count) { foreach ($x in $script:sessionLines) { Write-Host $x } } else { Write-Host '(nenhuma raid medida)' }
  foreach ($x in $sumL) { Write-Host $x }
  Write-Host "CSV: $csvPath"
}

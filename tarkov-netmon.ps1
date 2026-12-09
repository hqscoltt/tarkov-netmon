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
  [int]$TestSeconds = 30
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
function Ts([datetime]$t) { $t.ToString('yyyy-MM-dd HH:mm:ss.fff', $inv) }
function Parse-Ts([string]$s) { [datetime]::ParseExact($s.Substring(0, 23), 'yyyy-MM-dd HH:mm:ss.fff', $inv) }
function Parse-D([string]$s) { [double]::Parse($s.Trim(), [System.Globalization.NumberStyles]::Float, $inv) }

$script:dns = @{}
function Get-Rdns([string]$ip) {
  if (-not $ip -or $ip -eq '*') { return '' }
  if ($script:dns.ContainsKey($ip)) { return $script:dns[$ip] }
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
  }
}

function Write-RaidReport($raid, [string]$summaryFile) {
  $recs = $raid.Records
  if ($recs.Count -eq 0) { return $null }
  $end = $raid.End; if (-not $end) { $end = $recs[$recs.Count - 1].T }
  $stats = Get-TargetStats $recs
  $v = Get-PathVerdict $stats $LossThreshold
  $byIp = @{}; foreach ($s in $stats) { $byIp[$s.Ip] = $s }
  $L = New-Object System.Collections.Generic.List[string]

  $L.Add(('=' * 100))
  $L.Add("RAID  $($raid.Map)  |  servidor $($raid.Ip):$($raid.Port)  |  Sid $($raid.Sid)")
  $L.Add("Inicio $(Ts $raid.Start)   Fim $(Ts $end)   Duracao $([int]($end - $raid.Start).TotalMinutes) min   Segundos sondados: $(($recs | Where-Object { $_.Type -eq 'destino' }).Count)")
  $L.Add(('=' * 100))
  $L.Add('')
  $L.Add('REGRA: roteadores de transito limitam a taxa de resposta ICMP. Perda em salto intermediario')
  $L.Add('SO CONTA SE PERSISTIR em todos os saltos seguintes ate o destino. O numero que vale e o do')
  $L.Add('ULTIMO SALTO. Saltos marcados "limite ICMP" tem perda que some depois: NAO persiga esses roteadores.')
  $L.Add('')
  $L.Add("VEREDITO: $($v.Text)")
  foreach ($g in $raid.Game) {
    $L.Add("Medido pelo proprio jogo (UDP real, porta $($raid.Port)): rtt $(F $g.Rtt 1) ms, perda $(F $g.LossPct 2)%  [fim $(Ts $g.T)]")
    if ($v.Final -and -not $v.Degraded -and $g.LossPct -ge $LossThreshold) {
      $L.Add('  ATENCAO: o jogo viu perda UDP mas o ICMP ate o servidor esta limpo -> possivel tratamento diferente de UDP no caminho, ou problema no servidor.')
    }
  }
  $tos = @($raid.Events | Where-Object { $_.Text -like 'JOGO_TIMEOUT*' })
  if ($tos.Count) { foreach ($e in $tos) { $L.Add("Evento do jogo: $(Ts $e.T)  $($e.Text)") } }
  $L.Add('')
  $L.Add('CAMINHO (traceroute no inicio da raid) e medicao por salto:')
  $L.Add(('{0,4}  {1,-15} {2,-8} {3,6} {4,6} {5,8}  {6,6} {7,6} {8,6} {9,6} {10,6}  {11,-22} {12}' -f 'salto', 'ip', 'tipo', 'env', 'perd', 'perda%', 'min', 'media', 'p95', 'max', 'jitter', 'nota', 'dns reverso'))
  $rows = New-Object System.Collections.Generic.List[object]
  $gwS = $stats | Where-Object { $_.Type -eq 'gateway' } | Select-Object -First 1
  if ($gwS -and -not ($raid.Path | Where-Object { $_.Ip -eq $gwS.Ip })) { $rows.Add([pscustomobject]@{ Hop = 0; Ip = $gwS.Ip }) }
  foreach ($h in $raid.Path) { $rows.Add($h) }
  if (-not ($raid.Path | Where-Object { $_.Ip -eq $raid.Ip })) { $rows.Add([pscustomobject]@{ Hop = '?'; Ip = $raid.Ip }) }
  foreach ($h in $rows) {
    $s = $null; if ($byIp.ContainsKey($h.Ip)) { $s = $byIp[$h.Ip] }
    if (-not $s) { $L.Add(('{0,4}  {1,-15} {2}' -f $h.Hop, $h.Ip, 'sem resposta no traceroute (nao sondado)')); continue }
    $nota = ''
    if ($s.Lost -eq $s.Sent) { $nota = 'nao responde ICMP' }
    elseif ($v.Ignored | Where-Object { $_.Ip -eq $s.Ip }) { $nota = 'limite ICMP - ignorar' }
    if ($v.Degraded -and $v.Origin -and $s.Hop -ge $v.Origin.Hop -and $s.Lost -lt $s.Sent -and $s.Hop -le $v.Final.Hop) { $nota = 'PERDA PERSISTE' }
    if ($v.Degraded -and $v.Origin -and $s.Ip -eq $v.Origin.Ip) { $nota = '<< ORIGEM DA PERDA' }
    if ($v.Final -and $s.Ip -eq $v.Final.Ip) { $nota = ($nota + ' [NUMERO QUE VALE]').Trim() }
    $L.Add(('{0,4}  {1,-15} {2,-8} {3,6} {4,6} {5,8}  {6,6} {7,6} {8,6} {9,6} {10,6}  {11,-22} {12}' -f $h.Hop, $s.Ip, $s.Type, $s.Sent, $s.Lost, (F $s.LossPct 2), (F $s.Min 0), (F $s.Avg 1), (F $s.P95 0), (F $s.Max 0), (F $s.Jitter 1), $nota, (Get-Rdns $s.Ip)))
  }

  if ($v.Final) {
    $L.Add('')
    $L.Add("LINHA DO TEMPO do ultimo salto ($($v.Final.Ip)), por minuto  (<< = perda >= 2%):")
    $fr = @($recs | Where-Object { $_.Ip -eq $v.Final.Ip })
    foreach ($grp in ($fr | Group-Object { $_.T.ToString('HH:mm') })) {
      $st = Get-TargetStats $grp.Group
      $flag = ''; if ($st[0].LossPct -ge 2) { $flag = '<<' }
      $L.Add(('  {0}  perda {1,6}%  media {2,6} ms  max {3,6} ms  {4}' -f $grp.Name, (F $st[0].LossPct 1), (F $st[0].Avg 1), (F $st[0].Max 0), $flag))
    }
  }

  $L.Add('')
  $L.Add('MARCAS DE TRAVAMENTO (janela de 15 s antes ate 5 s depois de cada marca):')
  $marks = @($raid.Marks | Where-Object { $_.T -ge $raid.Start.AddSeconds(-5) -and $_.T -le $end.AddSeconds(5) } | Sort-Object T)
  if (-not $marks.Count) { $L.Add('  (nenhuma marca nesta raid)') }
  foreach ($m in $marks) {
    $a = $m.T.AddSeconds(-15); $b = $m.T.AddSeconds(5)
    $wr = @($recs | Where-Object { $_.T -ge $a -and $_.T -le $b })
    $nt = ''; if ($m.Note) { $nt = " ($($m.Note))" }
    if (-not $wr.Count) { $L.Add("  $($m.T.ToString('HH:mm:ss'))$nt : sem medicoes nessa janela"); continue }
    $ws = Get-TargetStats $wr
    $wv = Get-PathVerdict $ws $LossThreshold
    $L.Add("  $($m.T.ToString('HH:mm:ss'))$nt : $($wv.Text)")
    if ($wv.Final) { $L.Add("      ultimo salto na janela: perda $(F $wv.Final.LossPct 1)%, rtt medio $(F $wv.Final.Avg 1) ms, max $(F $wv.Final.Max 0) ms") }
    $near = @($raid.Events | Where-Object { $_.Text -like 'JOGO_*' -and $_.T -ge $m.T.AddSeconds(-30) -and $_.T -le $m.T.AddSeconds(10) })
    foreach ($e in $near) { $L.Add("      evento do jogo perto: $($e.T.ToString('HH:mm:ss')) $($e.Text)") }
  }

  $name = 'relatorio_{0}_{1}_{2}.txt' -f $raid.Start.ToString('yyyy-MM-dd_HH-mm-ss'), ($raid.Map -replace '[^\w\.-]', '_'), $raid.Ip
  $path = Join-Path $OutDir $name
  [System.IO.File]::WriteAllLines($path, $L, (New-Object System.Text.UTF8Encoding($true)))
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
  $line = '{0} | {1,-12} | {2,-28} | {3,-15} | {4}{5} | {6} | {7}' -f $raid.Start.ToString('yyyy-MM-dd HH:mm'), $raid.Map, $raid.Sid, $raid.Ip, $finalTxt, $gameTxt, $where, $name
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
        'stats'   { if ($cur -and $e.Ip -eq $cur.Ip) { $cur.Fim = $e.T; $cur.RttJogo = [Math]::Round($e.Rtt, 1); $cur.PerdaJogoPct = [Math]::Round($e.LossPct, 3); $cur = $null } }
      }
    }
  }
  $csv = Join-Path $OutDir 'historico_jogo.csv'
  $out | Select-Object Inicio, Fim, Mapa, Sid, Servidor, RttJogo, PerdaJogoPct, Timeouts, TimeoutsEm | Export-Csv -LiteralPath $csv -NoTypeInformation -Encoding UTF8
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
  foreach ($row in $rows) {
    $t = [datetime]::ParseExact($row.timestamp, 'yyyy-MM-dd HH:mm:ss.fff', $inv)
    if ($row.tipo -eq 'evento') {
      $ev = $row.evento
      if ($ev -like 'INICIO_RAID*') { $cur = New-Raid $row.servidor_ip $row.servidor_porta $row.mapa $row.raid_sid $t; $raids.Add($cur); continue }
      if (-not $cur) { continue }
      if ($ev -like 'CAMINHO *') {
        $cur.Path = @(($ev.Substring(8) -split ';') | Where-Object { $_ } | ForEach-Object { $p = $_ -split '='; [pscustomobject]@{ Hop = [int]$p[0]; Ip = $p[1] } })
      } elseif ($ev -match '^MARCA (\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d{3}) ?(.*)$') {
        $cur.Marks.Add([pscustomobject]@{ T = [datetime]::ParseExact($Matches[1], 'yyyy-MM-dd HH:mm:ss.fff', $inv); Note = $Matches[2] })
      } elseif ($ev -match '^JOGO_STATS rtt=([\d\.]+) perda=([\d\.]+)') {
        $cur.Game.Add([pscustomobject]@{ T = $t; Rtt = (Parse-D $Matches[1]); LossPct = (Parse-D $Matches[2]) })
        $cur.Events.Add([pscustomobject]@{ T = $t; Text = $ev })
      } elseif ($ev -like 'FIM_RAID*') { $cur.End = $t; $cur = $null }
      else { $cur.Events.Add([pscustomobject]@{ T = $t; Text = $ev }) }
      continue
    }
    if ($cur -and $row.em_raid -eq '1') {
      $rtt = $null; if ($row.rtt_ms) { $rtt = Parse-D $row.rtt_ms }
      $cur.Records.Add([pscustomobject]@{ T = $t; Hop = [int]$row.salto; Ip = $row.ip; Type = $row.tipo; Ok = ($row.perdido -eq '0'); Rtt = $rtt })
    }
  }
  $sum = Join-Path $OutDir ('resumo_' + [IO.Path]::GetFileNameWithoutExtension($Report) + '.txt')
  if (Test-Path -LiteralPath $sum) { Remove-Item -LiteralPath $sum }
  foreach ($r in $raids) { $l = Write-RaidReport $r $sum; if ($l) { Write-Host $l } }
  Write-Host "Resumo: $sum"
  return
}

# ================================================================ modo AO VIVO
$csvPath = Join-Path $OutDir ('netmon_{0}.csv' -f (Get-Date -Format 'yyyy-MM-dd_HH-mm'))
$SummaryFile = Join-Path $OutDir ('resumo_netmon_{0}.txt' -f (Get-Date -Format 'yyyy-MM-dd_HH-mm'))
$script:w = New-Object System.IO.StreamWriter($csvPath, $false, (New-Object System.Text.UTF8Encoding($false)))
$script:w.AutoFlush = $true
$script:w.WriteLine('timestamp,em_raid,raid_sid,mapa,servidor_ip,servidor_porta,salto,tipo,ip,rtt_ms,perdido,perda_60s_pct,evento')

$script:raid = $null
$script:lastRaid = $null
$script:win = @{}
$script:gw = Get-Gateway
$script:pendingDisc = $null
$script:sessionLines = New-Object System.Collections.Generic.List[string]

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
}

function Push-Win([string]$ip, [bool]$lost) {
  if (-not $script:win.ContainsKey($ip)) { $script:win[$ip] = New-Object 'System.Collections.Generic.Queue[bool]' }
  $q = $script:win[$ip]; $q.Enqueue($lost)
  while ($q.Count -gt 60) { [void]$q.Dequeue() }
  $c = 0; foreach ($x in $q) { if ($x) { $c++ } }
  100.0 * $c / $q.Count
}

function Start-Raid($ip, $port, $map, $sid, [datetime]$t, [string]$why = '') {
  if ($script:raid) { Finish-Raid 'nova raid sem desconexao registrada' }
  $script:raid = New-Raid $ip $port $map $sid $t
  $script:win = @{}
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
  Write-Host (" {0} saltos, {1} alvos sondados 1x/s" -f $path.Count, $targets.Count)
  foreach ($h in $path) { Write-Host ("   {0,2}  {1}" -f $h.Hop, $h.Ip) -ForegroundColor DarkGray }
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
    if ($line -notmatch '^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d{3})\|?(.*)$') { continue }
    $m = [pscustomobject]@{ T = [datetime]::ParseExact($Matches[1], 'yyyy-MM-dd HH:mm:ss.fff', $inv); Note = $Matches[2].Trim() }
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

# marcas antigas nao contam: posiciona no fim do arquivo
if (Test-Path -LiteralPath $MarksFile) { [void](Read-NewLines $MarksFile) }

Write-Host "Tarkov NetMon - monitor passivo (sem admin, sem tocar no processo do jogo)" -ForegroundColor White
Write-Host "  logs do jogo : $LogsDir"
Write-Host "  CSV          : $csvPath"
Write-Host "  resumo       : $SummaryFile"
Write-Host "  gateway      : $($script:gw)"
Write-Host "  marcas       : $MarksFile  (use marcar.cmd)"
Write-Host "  Ctrl+C para encerrar (fecha a raid aberta e gera o resumo)."

$curDir = $null
$lastDirCheck = [datetime]::MinValue
$lastProcCheck = [datetime]::MinValue
$lastGwCheck = Get-Date
$lastStatus = Get-Date
$gameRunning = $false
$goneSince = $null
$testEnd = $null

try {
  if ($TestTarget) {
    $testEnd = (Get-Date).AddSeconds($TestSeconds)
    Start-Raid $TestTarget 0 'TESTE' ('teste-' + (Get-Date -Format 'HHmmss')) (Get-Date) '(modo teste)'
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

    # ---- sondagem paralela
    $targets = $null
    if ($script:raid) { $targets = $script:raid.Targets }
    elseif ($script:gw) { $targets = @([pscustomobject]@{ Hop = 0; Ip = $script:gw; Type = 'gateway' }) }
    if ($targets) {
      $now = Get-Date
      $res = Invoke-ProbeRound $targets
      for ($i = 0; $i -lt $targets.Count; $i++) {
        $tg = $targets[$i]; $x = $res[$i]
        $l60 = Push-Win $tg.Ip (-not $x.Ok)
        Write-Row $now $tg.Hop $tg.Type $tg.Ip $x.Rtt (-not $x.Ok) $l60 ''
        if ($script:raid) { $script:raid.Records.Add([pscustomobject]@{ T = $now; Hop = $tg.Hop; Ip = $tg.Ip; Type = $tg.Type; Ok = $x.Ok; Rtt = $x.Rtt }) }
      }
      if ($script:raid -and ($now - $lastStatus).TotalSeconds -ge 30) {
        $lastStatus = $now
        $di = $targets.Count - 1
        $q = $script:win[$targets[$di].Ip]; $c = 0; foreach ($y in $q) { if ($y) { $c++ } }
        Write-Host ("[{0}] {1} {2} | destino: perda 60s {3}%  rtt {4} ms" -f $now.ToString('HH:mm:ss'), $script:raid.Map, $script:raid.Ip, (F (100.0 * $c / $q.Count) 1), (F $res[$di].Rtt 0))
      }
    }

    $el = ((Get-Date) - $tick).TotalMilliseconds
    if ($el -lt 1000) { Start-Sleep -Milliseconds ([int](1000 - $el)) }
  }
} finally {
  if ($script:raid) { Finish-Raid 'monitor encerrado' }
  if ($script:w) { $script:w.Dispose() }
  Write-Host ''
  Write-Host '================ RESUMO DESTA SESSAO ================' -ForegroundColor White
  if ($script:sessionLines.Count) { foreach ($l in $script:sessionLines) { Write-Host $l } } else { Write-Host '(nenhuma raid medida)' }
  Write-Host "CSV: $csvPath"
}

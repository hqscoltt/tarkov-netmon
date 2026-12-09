#requires -version 5.1
<#
  Janela separada para marcar o instante em que voce SENTIU travamento.
  Grava em dados\marcas.txt; o monitor le esse arquivo. Nao usa hotkey global.
  Botoes retroativos (-15 s, -30 s, -60 s) para marcar depois da troca de tiro.

  .\marcar.ps1          # abre a janela
  .\marcar.ps1 -Agora   # grava uma marca e sai (para atalho na area de trabalho / segundo monitor)
#>
param([switch]$Agora, [string]$OutDir)

if (-not $OutDir) { $OutDir = Join-Path $PSScriptRoot 'dados' }
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$file = Join-Path $OutDir 'marcas.txt'
$inv = [System.Globalization.CultureInfo]::InvariantCulture

function Add-Mark([int]$secondsAgo = 0, [string]$note = '') {
  $t = (Get-Date).AddSeconds(-$secondsAgo)
  $line = $t.ToString('yyyy-MM-ddTHH:mm:ss.fffzzz', $inv)   # ISO 8601 com fuso
  if ($note) { $line += '|' + ($note -replace '[\r\n|]', ' ') }
  [System.IO.File]::AppendAllText($file, $line + "`r`n")
  $t
}

if ($Agora) { [void](Add-Mark 0 'atalho'); [console]::Beep(880, 120); return }

Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()

$form = New-Object System.Windows.Forms.Form
$form.Text = 'Marcar travamento - Tarkov NetMon'
$form.ClientSize = New-Object System.Drawing.Size(330, 200)
$form.FormBorderStyle = 'FixedToolWindow'
$form.TopMost = $true
$form.StartPosition = 'Manual'
$form.Location = New-Object System.Drawing.Point(20, 20)

$big = New-Object System.Windows.Forms.Button
$big.Text = 'TRAVOU AGORA'
$big.Font = New-Object System.Drawing.Font('Segoe UI', 16, [System.Drawing.FontStyle]::Bold)
$big.BackColor = [System.Drawing.Color]::IndianRed
$big.ForeColor = [System.Drawing.Color]::White
$big.SetBounds(10, 10, 310, 70)
$form.Controls.Add($big)

$note = New-Object System.Windows.Forms.TextBox
$note.SetBounds(10, 88, 310, 24)
$form.Controls.Add($note)

$status = New-Object System.Windows.Forms.Label
$status.SetBounds(10, 160, 310, 34)
$status.Text = 'Nota opcional acima (ex.: "teleporte", "tiro nao registrou").'
$form.Controls.Add($status)

$script:count = 0
function Do-Mark([int]$ago) {
  $t = Add-Mark $ago $note.Text
  $script:count++
  $status.Text = "Marca $($script:count) gravada: $($t.ToString('HH:mm:ss'))"
  $note.Text = ''
}

$x = 10
foreach ($ago in 15, 30, 60) {
  $b = New-Object System.Windows.Forms.Button
  $b.Text = "foi ha $ago s"
  $b.SetBounds($x, 120, 100, 32)
  $b.Tag = $ago
  $b.Add_Click({ param($s, $e) Do-Mark ([int]$s.Tag) })
  $form.Controls.Add($b)
  $x += 105
}
$big.Add_Click({ Do-Mark 0 })

[void]$form.ShowDialog()

# Проверка собранного Atom на сервере Windows. Падение любого шага — ненулевой код выхода.
#   pwsh .github/smoke.ps1 -Exe target\release\atom.exe -Mode basic|memory|ipc|storm|storm-noframes|safemode
param(
  [Parameter(Mandatory)] [string] $Exe,
  [Parameter(Mandatory)] [string] $Mode,
  [string] $Out = "smoke-report"
)
$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Force $Out | Out-Null
$Exe = (Resolve-Path $Exe).Path
$dumps = Join-Path (Resolve-Path $Out).Path 'dumps'
New-Item -ItemType Directory -Force $dumps | Out-Null

# Дампы падений atom.exe и движка — в отчёт (Windows Error Reporting → LocalDumps).
foreach ($name in 'atom.exe', 'msedgewebview2.exe') {
  $key = "HKLM:\SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps\$name"
  New-Item -Force $key | Out-Null
  Set-ItemProperty $key DumpFolder $dumps
  Set-ItemProperty $key DumpType 2 -Type DWord
  Set-ItemProperty $key DumpCount 5 -Type DWord
}

# Локальный сайт для проверок (http://127.0.0.1:8123/…).
$web = Start-Process python -ArgumentList '.github/test-server.py', '8123' -PassThru -WindowStyle Hidden -RedirectStandardError (Join-Path $Out 'server.log')
Start-Sleep 2
$page = 'http://127.0.0.1:8123/page.html'

function New-Profile($name) {
  $dir = Join-Path $env:RUNNER_TEMP "atom-$name-$(Get-Random)"
  New-Item -ItemType Directory -Force $dir | Out-Null
  '{"search_engine":"google","startup":"new","auto_update":false}' | Out-File -Encoding utf8NoBOM (Join-Path $dir 'settings.json')
  $dir
}

function Start-Atom($profile, $test, [string[]] $urls) {
  $env:ATOM_DATA_DIR = $profile
  $env:ATOM_TEST = $test
  $env:ATOM_TEST_URL = $page
  Start-Process -FilePath $Exe -ArgumentList $urls -PassThru
}

function Tabs($profile) {
  $s = Join-Path $profile 'session.json'
  if (Test-Path $s) { ((Get-Content $s -Raw | ConvertFrom-Json).tabs).Count } else { -1 }
}

function Fault($since) {
  Get-WinEvent -FilterHashtable @{ LogName = 'Application'; StartTime = $since } -ErrorAction SilentlyContinue |
    Where-Object { $_.ProviderName -eq 'Application Error' } | Select-Object -First 1 |
    ForEach-Object { ($_.Message -split "`n" | Select-String 'Faulting application name|Faulting module name|Exception code|Fault offset') -join ' | ' }
}

# Держит Atom запущенным $seconds секунд; падение — ошибка с причиной.
function Watch($p, $seconds, $label) {
  $since = Get-Date
  for ($i = 0; $i -lt $seconds; $i++) {
    Start-Sleep 1
    if ($p.HasExited) {
      $why = Fault $since.AddSeconds(-5)
      throw "[$label] Atom закрылся через $i с, код 0x$('{0:X8}' -f $p.ExitCode). $why"
    }
  }
  "[$label] Atom работал $seconds с без сбоев"
}

$result = 0
try {
  switch ($Mode) {
    'basic' {
      $prof = New-Profile 'basic'
      $p = Start-Atom $prof '' @($page, 'https://example.com/', 'https://en.wikipedia.org/wiki/Rust')
      Watch $p 60 'basic'
      $n = Tabs $prof
      if ($n -ne 3) { throw "[basic] ожидалось 3 вкладки в session.json, найдено $n" }
      "[basic] вкладок: $n"
      Stop-Process -Id $p.Id
    }
    'memory' {
      $prof = New-Profile 'memory'
      $p = Start-Atom $prof 'memory-stress' @($page)
      Watch $p 130 'memory'
      "[memory] вкладок: $(Tabs $prof)"
      Stop-Process -Id $p.Id
    }
    'storm' {
      $prof = New-Profile 'storm'
      $p = Start-Atom $prof 'extinfo-storm' @($page, $page, $page)
      Watch $p 40 'storm'
      Stop-Process -Id $p.Id
    }
    { $_ -like 'walk*' } {
      $prof = New-Profile $Mode
      $p = Start-Atom $prof "extinfo-storm,$Mode" @($page, $page, $page)
      Watch $p 40 $Mode
      Stop-Process -Id $p.Id
    }
    'storm-noframes' {
      $prof = New-Profile 'stormnf'
      $p = Start-Atom $prof 'extinfo-storm,noframes' @($page, $page, $page)
      Watch $p 40 'storm-noframes'
      Stop-Process -Id $p.Id
    }
    'ipc' {
      $prof = New-Profile 'ipc'
      $p = Start-Atom $prof '' @('http://127.0.0.1:8123/ipc-spam.html')
      Watch $p 20 'ipc'
      $n = Tabs $prof
      if ($n -ne 1) { throw "[ipc] страница изменила число вкладок: $n вместо 1" }
      "[ipc] сайт не смог открыть или закрыть вкладки"
      Stop-Process -Id $p.Id
    }
    'safemode' {
      $prof = New-Profile 'safe'
      for ($i = 1; $i -le 3; $i++) {
        $p = Start-Atom $prof 'crash-at-start' @($page)
        $p.WaitForExit(20000) | Out-Null
        "[safemode] запуск $i завершён, код 0x$('{0:X8}' -f $p.ExitCode)"
      }
      $p = Start-Atom $prof '' @($page)
      Watch $p 25 'safemode'
      $launch = Get-Content (Join-Path $prof 'launch.json') -Raw | ConvertFrom-Json
      if (-not $launch.safe_mode) { throw "[safemode] после трёх падений безопасный режим не включился: $(ConvertTo-Json $launch -Compress)" }
      "[safemode] безопасный режим включился"
      Stop-Process -Id $p.Id
    }
    'download' {
      # Три вида загрузки: прямая ссылка, <a download> со страницы и настоящий файл с GitHub (через переадресацию).
      $prof = New-Profile 'download'
      $dl = Join-Path $env:USERPROFILE 'Downloads'
      Remove-Item -ErrorAction SilentlyContinue (Join-Path $dl '*')
      $gh = 'https://github.com/Prokurennyy/Atom/releases/download/v0.1.0-alpha.11/atom-bench-windows-x64.exe'
      $p = Start-Atom $prof 'download' @('http://127.0.0.1:8123/file.bin', 'http://127.0.0.1:8123/dl.html', 'http://127.0.0.1:8123/blob.html', 'http://127.0.0.1:8123/data.html', 'http://127.0.0.1:8123/newtab.html', $gh, 'http://ipv4.download.thinkbroadband.com/5MB.zip')
      Watch $p 40 'download'
      $p.CloseMainWindow() | Out-Null; Start-Sleep 3; if (-not $p.HasExited) { $p.Kill() }
      $log = Join-Path $prof 'test.log'
      if (Test-Path $log) { Get-Content $log | ForEach-Object { "[download] log: $_" } } else { "[download] test.log нет" }
      Copy-Item -ErrorAction SilentlyContinue $log $Out
      $miss = @()
      foreach ($f in 'file.bin', 'file2.bin', 'file3.bin', 'file4.bin', 'file5.txt', 'guarded.bin', 'atom-bench-windows-x64.exe', '5MB.zip') {
        if (Test-Path (Join-Path $dl $f)) { "[download] скачан: $f" } else { $miss += $f }
      }
      $g = Get-Item -ErrorAction SilentlyContinue (Join-Path $dl 'guarded.bin')
      if ($g -and $g.Length -ne 2000000) { $miss += "guarded.bin целиком (размер $($g.Length))" }
      foreach ($f in 'file.bin', 'atom-bench-windows-x64.exe') {
        $z = Get-Content -ErrorAction SilentlyContinue -Stream Zone.Identifier (Join-Path $dl $f)
        $line = "метка Windows для ${f}: $(if ($z) { ($z | Where-Object { $_ -notmatch 'Url=' }) -join ' | ' } else { 'НЕТ' })"
        "[download] $line"
        Write-Host "::notice title=download::$line"
      }
      Get-ChildItem $dl -ErrorAction SilentlyContinue | ForEach-Object { "[download] в папке: $($_.Name) $($_.Length)" }
      Get-Content -ErrorAction SilentlyContinue (Join-Path $Out 'server.log') | Select-String 'guarded' | ForEach-Object { "[download] сервер: $_" }
      if ($miss) { throw "[download] не скачались: $($miss -join ', ')" }
    }
    default { throw "Неизвестный режим $Mode" }
  }
} catch {
  "ОШИБКА: $_"
  $result = 1
} finally {
  Stop-Process -Id $web.Id -ErrorAction SilentlyContinue
  Get-Process atom -ErrorAction SilentlyContinue | Stop-Process -ErrorAction SilentlyContinue
  $env:ATOM_TEST = ''
}
exit $result

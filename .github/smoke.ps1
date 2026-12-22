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

function New-Profile($name, $extra = '') {
  $dir = Join-Path $env:RUNNER_TEMP "atom-$name-$(Get-Random)"
  New-Item -ItemType Directory -Force $dir | Out-Null
  "{`"search_engine`":`"google`",`"startup`":`"new`",`"auto_update`":false$extra}" | Out-File -Encoding utf8NoBOM (Join-Path $dir 'settings.json')
  $dir
}

# Нажимает «Сохранить» в окнах Windows «Сохранить как», которые открыл Atom, и пишет их заголовки.
function Start-DialogClicker($seconds, $log) {
  Start-Job -ArgumentList $seconds, $log -ScriptBlock {
    param($seconds, $log)
    Add-Type -TypeDefinition @'
using System; using System.Text; using System.Diagnostics; using System.Runtime.InteropServices; using System.Collections.Generic;
public static class Dlg {
  delegate bool EnumProc(IntPtr h, IntPtr l);
  [DllImport("user32.dll")] static extern bool EnumWindows(EnumProc f, IntPtr l);
  [DllImport("user32.dll")] static extern int GetClassName(IntPtr h, StringBuilder s, int n);
  [DllImport("user32.dll")] static extern int GetWindowText(IntPtr h, StringBuilder s, int n);
  [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
  [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr h);
  [DllImport("user32.dll")] static extern IntPtr SendMessage(IntPtr h, uint m, IntPtr w, IntPtr l);
  public static List<string> PressSave() {
    var done = new List<string>();
    EnumWindows((h, l) => {
      var c = new StringBuilder(64); GetClassName(h, c, 64);
      if (c.ToString() != "#32770" || !IsWindowVisible(h)) return true;
      uint pid; GetWindowThreadProcessId(h, out pid);
      string name; try { name = Process.GetProcessById((int)pid).ProcessName; } catch { return true; }
      if (name != "atom") return true;
      var t = new StringBuilder(256); GetWindowText(h, t, 256);
      SendMessage(h, 0x0111, (IntPtr)1, IntPtr.Zero); // WM_COMMAND IDOK — «Сохранить»
      done.Add(t.ToString());
      return true;
    }, IntPtr.Zero);
    return done;
  }
}
'@
    $end = (Get-Date).AddSeconds($seconds)
    while ((Get-Date) -lt $end) {
      foreach ($t in [Dlg]::PressSave()) { Add-Content $log "окно «$t»: нажато «Сохранить»" }
      Start-Sleep -Milliseconds 700
    }
  }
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
      $prof = New-Profile 'download' ',"ask_save_path":false,"confirm_programs":false'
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
        if (Test-Path (Join-Path $dl $f)) { "[download] скачан: $f" }
        elseif ($f -like '*.exe' -and (Select-String -Quiet -Path $log -Pattern "^download-held url=.*$([regex]::Escape($f))|^download-held url=https://release-assets")) {
          # Неподписанную программу SmartScreen держит до решения человека: это его защита, не сбой.
          Write-Host "::notice title=download::$f задержан SmartScreen, Atom открыл окно с решением"
        } else { $miss += $f }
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
      if ($miss) { Write-Host "::notice title=download::НЕТ: $($miss -join ', ')"; throw "[download] не скачались: $($miss -join ', ')" }
      Write-Host "::notice title=download::все 8 видов загрузки сохранены"
    }
    'guard' {
      # Защита загрузок с настройками по умолчанию (оба переключателя включены).
      $dl = Join-Path $env:USERPROFILE 'Downloads'
      Remove-Item -ErrorAction SilentlyContinue (Join-Path $dl '*')
      $fail = @()

      # 1. Невидимая ссылка на evil.exe, «Отменить» в подтверждении; photo.zip — через «Сохранить как».
      $prof = New-Profile 'guard1'
      $clog = Join-Path $Out 'dialogs1.log'
      $job = Start-DialogClicker 35 $clog
      $p = Start-Atom $prof 'confirm-cancel' @('http://127.0.0.1:8123/evil.html', 'http://127.0.0.1:8123/photo.zip')
      Watch $p 30 'guard'
      $p.CloseMainWindow() | Out-Null; Start-Sleep 3; if (-not $p.HasExited) { $p.Kill() }
      Wait-Job $job -Timeout 10 | Out-Null; Remove-Job $job -Force
      $log = Get-Content -ErrorAction SilentlyContinue (Join-Path $prof 'test.log') | Where-Object { $_ -notmatch '^(nav|blocked) ' }
      $log | ForEach-Object { "[guard] log: $_" }
      Get-Content -ErrorAction SilentlyContinue $clog | ForEach-Object { "[guard] $_" }
      if (Test-Path (Join-Path $dl 'evil.exe')) { $fail += 'evil.exe сохранился без подтверждения' } else { '[guard] evil.exe не сохранён' }
      if (-not ($log -match '^confirm-shown name=evil.exe')) { $fail += 'окно подтверждения для evil.exe не показано' }
      if (-not ($log -match '^save-dialog name=photo.zip')) { $fail += '«Сохранить как» для photo.zip не открылось' }
      if (Test-Path (Join-Path $dl 'photo.zip')) { '[guard] photo.zip сохранён через «Сохранить как»' } else { $fail += 'photo.zip не сохранён' }

      # 2. Прямая ссылка на setup.exe, «Сохранить» в подтверждении, затем «Сохранить как».
      $prof = New-Profile 'guard2'
      $clog = Join-Path $Out 'dialogs2.log'
      $job = Start-DialogClicker 30 $clog
      $p = Start-Atom $prof 'confirm-save' @('http://127.0.0.1:8123/setup.exe')
      Watch $p 25 'guard'
      # Снимок экрана: если SmartScreen задержал файл, видно его предупреждение в окне движка.
      Add-Type -AssemblyName System.Drawing, System.Windows.Forms
      $shots = Join-Path (Get-Location) 'shots'; New-Item -ItemType Directory -Force $shots | Out-Null
      $bounds = [Windows.Forms.Screen]::PrimaryScreen.Bounds
      $bmp = New-Object Drawing.Bitmap $bounds.Width, $bounds.Height
      [Drawing.Graphics]::FromImage($bmp).CopyFromScreen(0, 0, 0, 0, $bmp.Size)
      $bmp.Save((Join-Path $shots 'guard-setup.png'), [Drawing.Imaging.ImageFormat]::Png)
      $p.CloseMainWindow() | Out-Null; Start-Sleep 3; if (-not $p.HasExited) { $p.Kill() }
      Wait-Job $job -Timeout 10 | Out-Null; Remove-Job $job -Force
      $log = Get-Content -ErrorAction SilentlyContinue (Join-Path $prof 'test.log') | Where-Object { $_ -notmatch '^(nav|blocked) ' }
      $log | ForEach-Object { "[guard] log: $_" }
      Get-Content -ErrorAction SilentlyContinue $clog | ForEach-Object { "[guard] $_" }
      $s = Get-Item -ErrorAction SilentlyContinue (Join-Path $dl 'setup.exe')
      if ($s -and $s.Length -eq 200000) { '[guard] setup.exe сохранён после «Сохранить»' }
      elseif ($log -match '^download-held') {
        # SmartScreen не знает файл и ждёт решения человека: Atom показал окно движка.
        Write-Host "::notice title=guard::setup.exe задержан SmartScreen, Atom открыл окно с решением"
      } else { $fail += 'setup.exe не сохранён после подтверждения' }

      foreach ($f in $fail) { Write-Host "::notice title=guard::НЕТ: $f" }
      if ($fail) { throw "[guard] $($fail -join '; ')" }
      Write-Host "::notice title=guard::все проверки защиты загрузок пройдены"
    }
    'shots' {
      # Снимки для поста: окно 1600x900, русский интерфейс.
      Add-Type -AssemblyName System.Drawing
      Add-Type -TypeDefinition @'
using System; using System.Runtime.InteropServices;
public static class Win {
  [StructLayout(LayoutKind.Sequential)] public struct RECT { public int L, T, R, B; }
  [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
  [DllImport("user32.dll")] public static extern bool MoveWindow(IntPtr h, int x, int y, int w, int hh, bool r);
  [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
  [DllImport("user32.dll")] public static extern int GetSystemMetrics(int i);
  [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Ansi)]
  public struct DEVMODE {
    [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)] public string dmDeviceName;
    public short dmSpecVersion, dmDriverVersion, dmSize, dmDriverExtra; public int dmFields;
    public int dmPositionX, dmPositionY, dmDisplayOrientation, dmDisplayFixedOutput;
    public short dmColor, dmDuplex, dmYResolution, dmTTOption, dmCollate;
    [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)] public string dmFormName;
    public short dmLogPixels; public int dmBitsPerPel, dmPelsWidth, dmPelsHeight, dmDisplayFlags, dmDisplayFrequency;
    public int dmICMMethod, dmICMIntent, dmMediaType, dmDitherType, dmReserved1, dmReserved2, dmPanningWidth, dmPanningHeight;
  }
  [DllImport("user32.dll")] public static extern bool EnumDisplaySettings(string d, int m, ref DEVMODE dm);
  [DllImport("user32.dll")] public static extern int ChangeDisplaySettings(ref DEVMODE dm, int f);
  public static int SetRes(int w, int h) {
    var dm = new DEVMODE(); dm.dmSize = (short)Marshal.SizeOf(typeof(DEVMODE));
    EnumDisplaySettings(null, -1, ref dm);
    dm.dmPelsWidth = w; dm.dmPelsHeight = h; dm.dmFields = 0x80000 | 0x100000;
    return ChangeDisplaySettings(ref dm, 0);
  }
}
'@
      $res = [Win]::SetRes(1920, 1080)
      "[shots] смена разрешения: код $res"
      Start-Sleep 2
      # Тестовый сайт под понятным именем вместо 127.0.0.1.
      Add-Content -Path "$env:SystemRoot\System32\drivers\etc\hosts" -Value "`n127.0.0.1 files.example.com"
      $base = 'http://files.example.com:8123'
      $shots = Join-Path (Get-Location) 'shots'
      New-Item -ItemType Directory -Force $shots | Out-Null
      "[shots] экран: $([Win]::GetSystemMetrics(0))x$([Win]::GetSystemMetrics(1))"
      function Shot($p, $name) {
        $h = $p.MainWindowHandle
        [Win]::SetForegroundWindow($h) | Out-Null
        Start-Sleep -Milliseconds 400
        $r = New-Object Win+RECT; [Win]::GetWindowRect($h, [ref]$r) | Out-Null
        $w = $r.R - $r.L; $hh = $r.B - $r.T
        $bmp = New-Object Drawing.Bitmap $w, $hh
        $g = [Drawing.Graphics]::FromImage($bmp)
        $g.CopyFromScreen($r.L, $r.T, 0, 0, $bmp.Size)
        $bmp.Save((Join-Path $shots "$name.png"), [Drawing.Imaging.ImageFormat]::Png)
        "[shots] снимок $name.png: ${w}x${hh}"
      }
      function Place($p) {
        for ($i = 0; $i -lt 20 -and $p.MainWindowHandle -eq 0; $i++) { Start-Sleep -Milliseconds 300; $p.Refresh() }
        $sw = [Win]::GetSystemMetrics(0); $sh = [Win]::GetSystemMetrics(1)
        $w = [Math]::Min(1600, $sw); $hh = [Math]::Min(900, $sh - 40)
        [Win]::MoveWindow($p.MainWindowHandle, 0, 0, $w, $hh, $true) | Out-Null
      }
      $dl = Join-Path $env:USERPROFILE 'Downloads'
      Remove-Item -ErrorAction SilentlyContinue (Join-Path $dl '*')
      $site = 'https://github.com/Prokurennyy/Atom'

      # 1. Окно подтверждения программы поверх сайта.
      $prof = New-Profile 'shot1' ',"language":"ru","ask_save_path":false'
      $p = Start-Atom $prof '' @($site, "$base/shot1.html")
      Place $p
      Start-Sleep 14
      Shot $p 'confirm'
      $p.Kill(); Start-Sleep 2

      # 2. Панель загрузок с ходом загрузки.
      $prof = New-Profile 'shot2' ',"language":"ru","ask_save_path":false'
      $p = Start-Atom $prof '' @($site, "$base/shot2.html")
      Place $p
      Start-Sleep 22
      Shot $p 'downloads'
      $p.Kill(); Start-Sleep 2
    }
    'typing' {
      # Набор в адресной строке, пока появляются подсказки и создаётся фоновая вкладка.
      Add-Type -TypeDefinition @'
using System; using System.Runtime.InteropServices;
public static class Fg { [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h); }
'@
      $text = '127.0.0.1:8123/page'
      $prof = New-Profile 'typing'
      $env:ATOM_TEST_URL = 'http://127.0.0.1:8123/page.html?bg'
      $p = Start-Atom $prof 'typing' @('http://127.0.0.1:8123/page.html')
      $log = Join-Path $prof 'test.log'
      for ($i = 0; $i -lt 80 -and -not ((Test-Path $log) -and (Select-String -Quiet -Path $log -Pattern '^typing-ready')); $i++) { Start-Sleep -Milliseconds 250 }
      $p.Refresh(); [Fg]::SetForegroundWindow($p.MainWindowHandle) | Out-Null
      $sh = New-Object -ComObject WScript.Shell
      foreach ($c in $text.ToCharArray()) { $sh.SendKeys([string]$c); Start-Sleep -Milliseconds 150 }
      Start-Sleep 9
      "[typing] Atom жив: $(-not $p.HasExited); код выхода: $(if ($p.HasExited) { $p.ExitCode })"
      Get-ChildItem $prof | ForEach-Object { "[typing] в профиле: $($_.Name)" }
      foreach ($f in 'crash.log', 'crash-native.log') { $c = Join-Path $prof $f; if (Test-Path $c) { Get-Content $c | ForEach-Object { "[typing] ${f}: $_" } } }
      $p.CloseMainWindow() | Out-Null; Start-Sleep 3; if (-not $p.HasExited) { $p.Kill() }
      Remove-Item -ErrorAction SilentlyContinue Env:ATOM_TEST_URL
      $lines = Get-Content -ErrorAction SilentlyContinue -Path $log | Where-Object { $_ -match '^(typing|suggest-popup|testval)' }
      $lines | ForEach-Object { "[typing] log: $_" }
      $got = ($lines | Where-Object { $_ -like 'testval=*' } | Select-Object -Last 1) -replace '^testval=', ''
      Write-Host "::notice title=typing::напечатано «$text», в строке «$got»; подсказки открывались: $(@($lines | Where-Object { $_ -eq 'suggest-popup' }).Count)"
      if ($got -ne $text) { throw "[typing] в адресной строке «$got» вместо «$text»" }
    }
    'perms' {
      # Разрешения: окно Atom, ответ с «Запомнить», решения вспоминаются и видны в настройках.
      $fail = @()
      $page = 'http://127.0.0.1:8123/perm.html'
      function Run-Perm($prof, $mode, $urls, $secs) {
        $p = Start-Atom $prof $mode $urls
        Watch $p $secs 'perms' | Write-Host
        $p.CloseMainWindow() | Out-Null; Start-Sleep 3; if (-not $p.HasExited) { $p.Kill() }
        $log = Join-Path $prof 'test.log'
        $lines = @(Get-Content -ErrorAction SilentlyContinue $log | Where-Object { $_ -notmatch '^(nav|blocked) ' })
        Remove-Item -ErrorAction SilentlyContinue $log
        foreach ($x in $lines) { Write-Host "[perms] $mode log: $x" }
        return ,$lines
      }
      # 1. Запретить с запоминанием.
      $deny = New-Profile 'perm-deny'
      $l = Run-Perm $deny 'perm-deny' @($page) 22
      if (-not ($l -match '^perm-ask kind=notifications')) { $fail += 'нет окна для уведомлений' }
      if (-not ($l -match 'notif:denied')) { $fail += 'уведомления не запрещены' }
      # 2. Разрешить с запоминанием (новый профиль).
      $allow = New-Profile 'perm-allow'
      $l = Run-Perm $allow 'perm-allow' @($page) 22
      if (-not ($l -match 'notif:granted')) { $fail += 'уведомления не разрешены' }
      # navigator.permissions.query для геолокации в WebView2 не видит решение профиля,
      # поэтому проверяем по журналу: спросили, ответили, а в шаге 3 больше не спрашивают.
      if (-not ($l -match '^perm-answer kind=geolocation allow=true remember=true')) { $fail += 'геолокация не разрешена' }
      # 3. Тот же профиль: окон нет, решения помнятся, список в настройках.
      $l = Run-Perm $allow 'perm-none' @($page, 'https://atom.localhost/settings') 20
      if ($l -match '^perm-ask') { $fail += 'спросил повторно, хотя решение запомнено' }
      if (-not ($l -match 'notif:granted')) { $fail += 'решение не запомнилось' }
      if (-not ($l -match '^perm-list n=[1-9]')) { $fail += 'настройки не показали сохранённые решения' }
      foreach ($f in $fail) { Write-Host "::notice title=perms::НЕТ: $f" }
      if ($fail) { throw "[perms] $($fail -join '; ')" }
      Write-Host "::notice title=perms::окно, ответ, запоминание и список в настройках работают"
    }
    'webview2-autofill' {
      # Шаг 0b: подставляет ли движок СТАРЫЕ пароли при IsPasswordAutosaveEnabled = false.
      # Только отдельный тестовый профиль и выдуманные данные; обычный профиль Atom не трогается.
      Add-Type -TypeDefinition @'
using System; using System.Runtime.InteropServices;
public static class PwIn {
  [StructLayout(LayoutKind.Sequential)] public struct POINT { public int X; public int Y; }
  [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
  [DllImport("user32.dll")] public static extern bool ClientToScreen(IntPtr h, ref POINT p);
  [DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y);
  [DllImport("user32.dll")] public static extern void mouse_event(uint f, int x, int y, uint d, UIntPtr e);
  [DllImport("user32.dll")] public static extern uint GetDpiForWindow(IntPtr h);
  public static void Click(IntPtr h, double lx, double ly) {
    double k = GetDpiForWindow(h) / 96.0; if (k <= 0) k = 1;
    POINT p = new POINT { X = (int)(lx * k), Y = (int)(ly * k) };
    ClientToScreen(h, ref p); SetForegroundWindow(h); System.Threading.Thread.Sleep(200);
    SetCursorPos(p.X, p.Y); mouse_event(2, 0, 0, 0, UIntPtr.Zero); mouse_event(4, 0, 0, 0, UIntPtr.Zero);
  }
}
'@
      $bar = 96   # BAR_HEIGHT: страница начинается под панелью Atom
      $web2 = Start-Process python -ArgumentList '.github/test-server.py', '8124' -PassThru -WindowStyle Hidden
      $A = 'http://127.0.0.1:8123/login.html'; $B = 'http://127.0.0.1:8124/login.html'
      $user = 'test-user'; $pass = 'TestPassA2026x'
      $prof = New-Profile 'pw0b'
      $shots = Join-Path (Get-Location) 'shots'; New-Item -ItemType Directory -Force $shots | Out-Null
      Add-Type -AssemblyName System.Drawing, System.Windows.Forms
      $res = [ordered]@{}
      function Shot($name) {
        $bnd = [Windows.Forms.Screen]::PrimaryScreen.Bounds
        $bmp = New-Object Drawing.Bitmap $bnd.Width, $bnd.Height
        [Drawing.Graphics]::FromImage($bmp).CopyFromScreen(0, 0, 0, 0, $bmp.Size)
        $bmp.Save((Join-Path $shots "pw0b-$name.png"), [Drawing.Imaging.ImageFormat]::Png)
      }
      function Wait-Log($pattern, $secs) {
        $log = Join-Path $prof 'test.log'
        for ($i = 0; $i -lt $secs * 4; $i++) {
          if ((Test-Path $log) -and (Select-String -Quiet -Path $log -Pattern $pattern)) { return $true }
          Start-Sleep -Milliseconds 250
        }
        return $false
      }
      function Titles() { @(Get-Content -ErrorAction SilentlyContinue (Join-Path $prof 'test.log') | Where-Object { $_ -match '^(title|autosave)' }) }
      function Last-Title($tag) { (Titles | Where-Object { $_ -match " $tag " } | Select-Object -Last 1) }
      function Open($test, $url) {
        Remove-Item -ErrorAction SilentlyContinue (Join-Path $prof 'test.log')
        $p = Start-Atom $prof $test @($url)
        for ($i = 0; $i -lt 40 -and $p.MainWindowHandle -eq 0; $i++) { Start-Sleep -Milliseconds 250; $p.Refresh() }
        if (-not (Wait-Log 'title tab=\d+ login-ready' 20)) { Write-Host "[pw0b] страница входа не загрузилась" }
        return $p
      }
      function Close($p) { $p.CloseMainWindow() | Out-Null; Start-Sleep 3; if (-not $p.HasExited) { $p.Kill() }; Start-Sleep 1 }
      function Login($p, $u, $pw) {
        [PwIn]::Click($p.MainWindowHandle, 190, $bar + 56)   # поле логина
        Start-Sleep -Milliseconds 500
        $sh = New-Object -ComObject WScript.Shell
        $sh.SendKeys("^a"); foreach ($c in $u.ToCharArray()) { $sh.SendKeys([string]$c); Start-Sleep -Milliseconds 40 }
        $sh.SendKeys("{TAB}"); foreach ($c in $pw.ToCharArray()) { $sh.SendKeys([string]$c); Start-Sleep -Milliseconds 40 }
        $sh.SendKeys("{ENTER}")
        return (Wait-Log 'title tab=\d+ welcome' 15)
      }
      function Check-Fill($p, $phase) {
        # 1) признаки автозаполнения через 4 с без действий человека; 2) после клика по пустому месту.
        Wait-Log 'title tab=\d+ check ' 10 | Out-Null
        $c = Last-Title 'check'
        [PwIn]::Click($p.MainWindowHandle, 700, $bar + 400)
        Wait-Log 'title tab=\d+ after-click ' 5 | Out-Null
        $a = Last-Title 'after-click'
        Shot "$phase-fill"
        if ($a -notmatch "plen=$($pass.Length)\b") {
          # Запасной путь: движок не заполнил сам — клик в поле логина, первая подсказка.
          [PwIn]::Click($p.MainWindowHandle, 190, $bar + 56); Start-Sleep 1
          Shot "$phase-suggest"
          $sh = New-Object -ComObject WScript.Shell; $sh.SendKeys("{DOWN}"); Start-Sleep -Milliseconds 400; $sh.SendKeys("{ENTER}"); Start-Sleep 1
          [PwIn]::Click($p.MainWindowHandle, 700, $bar + 400); Start-Sleep 1.5
          $a = (Titles | Where-Object { $_ -match ' (after-click|after-key) ' } | Select-Object -Last 1)
          Write-Host "[pw0b] ${phase}: запасной путь через подсказку"
        }
        Write-Host "[pw0b] ${phase}: без действий: $c"
        Write-Host "[pw0b] ${phase}: после клика: $a"
        $ok = ($a -match "ulen=$($user.Length)\b") -and ($a -match "plen=$($pass.Length)\b")
        return $ok
      }
      # Окно движка «Save your password?» не видно через UI Automation (проверено: видны только
      # кнопки панели Atom). Ищем его синюю кнопку «Save» на снимке экрана: в интерфейсе Atom и
      # на тестовой странице синего нет. Возвращает центр кнопки в пикселях экрана или $null.
      function Find-SaveButton($secs) {
        $deadline = (Get-Date).AddSeconds($secs)
        while ((Get-Date) -lt $deadline) {
          $bnd = [Windows.Forms.Screen]::PrimaryScreen.Bounds
          $bmp = New-Object Drawing.Bitmap $bnd.Width, $bnd.Height
          [Drawing.Graphics]::FromImage($bmp).CopyFromScreen(0, 0, 0, 0, $bmp.Size)
          $n = 0; $sx = 0; $sy = 0
          for ($y = 0; $y -lt [int]($bnd.Height * 0.8); $y += 2) {
            for ($x = [int]($bnd.Width * 0.4); $x -lt $bnd.Width; $x += 2) {
              $c = $bmp.GetPixel($x, $y)
              if ($c.B -gt 170 -and $c.R -lt 80 -and $c.G -gt 60 -and $c.G -lt 140) { $n++; $sx += $x; $sy += $y }
            }
          }
          $bmp.Dispose()
          if ($n -gt 150) { return @([int]($sx / $n), [int]($sy / $n), $n) }
          Start-Sleep -Milliseconds 700
        }
        return $null
      }
      function Click-Screen($x, $y) {
        [PwIn]::SetCursorPos($x, $y); [PwIn]::mouse_event(2, 0, 0, 0, [UIntPtr]::Zero); [PwIn]::mouse_event(4, 0, 0, 0, [UIntPtr]::Zero)
      }
      $ld = { (Get-ChildItem -Recurse -ErrorAction SilentlyContinue -Path $prof -Filter 'Login Data' | Select-Object -First 1).FullName }
      function Db() { $f = & $ld; if ($f) { python .github/pwdb.py $f $user } else { 'pwdb: no database' } }

      # Фаза 1: автосохранение включено (как сейчас), сохраняем пароль сайта A.
      $p = Open 'pwtest' $A
      $sent = Login $p $user $pass
      Shot 'phase1-after-submit'
      $save = Find-SaveButton 12
      if ($save) {
        Write-Host "[pw0b] фаза 1: окно сохранения найдено, кнопка в ($($save[0]), $($save[1])), точек $($save[2])"
        [PwIn]::SetForegroundWindow($p.MainWindowHandle) | Out-Null; Start-Sleep -Milliseconds 300
        # Первый клик лишь активирует окно движка (кнопка получает фокус) — до трёх попыток,
        # последняя — пробелом по кнопке в фокусе.
        for ($try = 1; $try -le 3; $try++) {
          if ($try -lt 3) { Click-Screen $save[0] $save[1] } else { (New-Object -ComObject WScript.Shell).SendKeys(' ') }
          Start-Sleep 1.5
          if (-not (Find-SaveButton 1)) { Write-Host "[pw0b] фаза 1: «Save» сработала с попытки $try"; break }
        }
        Shot 'phase1-after-save'
        Write-Host "[pw0b] фаза 1: окно сохранения после клика осталось: $([bool](Find-SaveButton 2))"
      } else { Write-Host "[pw0b] фаза 1: окно сохранения не найдено" }
      Start-Sleep 6; Close $p
      Get-ChildItem -Recurse -ErrorAction SilentlyContinue -Path $prof -Filter 'Login Data*' | ForEach-Object { Write-Host "[pw0b] фаза 1: файл $($_.FullName.Substring($prof.Length)) $($_.Length) байт" }
      $db1 = @(Db); $db1 | ForEach-Object { Write-Host "[pw0b] фаза 1 $_" }
      $res['1. Сохранить старый пароль'] = $sent -and ($db1 -match 'entries 1') -and ($db1 -match '127.0.0.1:8123.*login-match=True')

      # Фаза 2: контроль — движок подставляет пароль при включённом автосохранении.
      $p = Open 'pwtest' $A
      $res['2. Контроль: подставляется при включённом'] = Check-Fill $p 'phase2'
      Close $p

      # Фаза 3: главная — автосохранение выключено тестовым флагом, старый пароль подставляется?
      $p = Open 'pwtest,autosave-off' $A
      $applied = [bool](Titles | Where-Object { $_ -eq 'autosave-off applied' })
      Write-Host "[pw0b] фаза 3: флаг применён: $applied"
      $res['3. Подставляется при выключенном автосохранении'] = $applied -and (Check-Fill $p 'phase3')
      Close $p

      # Фаза 4: при выключенном автосохранении новый пароль (сайт B) не сохраняется.
      $p = Open 'pwtest,autosave-off' $B
      $sent = Login $p 'other-user' 'OtherPassB2026y'
      $found4 = [bool](Find-SaveButton 8)
      Write-Host "[pw0b] фаза 4: окно сохранения появилось: $found4"
      Shot 'phase4-after-submit'
      Close $p
      $db4 = @(Db); $db4 | ForEach-Object { Write-Host "[pw0b] фаза 4 $_" }
      $res['4. Новый пароль не сохраняется'] = $sent -and (-not $found4) -and ($db4 -match 'entries 1') -and -not ($db4 -match '127.0.0.1:8124')

      # Фаза 5: откат — без флага A подставляется, на B снова предлагают сохранить (не нажимаем).
      $p = Open 'pwtest' $A
      $fill5 = Check-Fill $p 'phase5'
      Close $p
      $p = Open 'pwtest' $B
      $sent = Login $p 'other-user' 'OtherPassB2026y'
      $prompt5 = [bool](Find-SaveButton 12)
      Write-Host "[pw0b] фаза 5: окно сохранения появилось: $prompt5"
      Shot 'phase5-prompt'
      Close $p
      $res['5. Откат: подставляется, окно сохранения вернулось'] = $fill5 -and $sent -and $prompt5

      Stop-Process -Id $web2.Id -ErrorAction SilentlyContinue
      Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $prof
      Write-Host "[pw0b] тестовый профиль удалён: $(-not (Test-Path $prof))"
      foreach ($k in $res.Keys) { Write-Host "::notice title=pw0b::$k — $(if ($res[$k]) { 'ДА' } else { 'НЕТ' })" }
      if (-not $res['3. Подставляется при выключенном автосохранении']) { throw '[pw0b] главная проверка (фаза 3) не подтверждена' }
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

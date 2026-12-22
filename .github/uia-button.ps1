# Шаг 0b: ищет кнопку в окнах движка WebView2 (окно «Сохранить пароль?») через UI Automation.
# Запускается в Windows PowerShell 5.1: там есть System.Windows.Automation.
#   -Mode click — нажать первую найденную кнопку из списка имён; find — только сообщить.
# Печатает строки «uia: …». Имена других кнопок печатаются для отладки (без значений полей).
param([string]$Mode = 'find', [int]$Seconds = 10, [string]$Names = 'Save|Сохранить|Зберегти')
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes
$re = "^($Names)$"
$pids = @(Get-Process msedgewebview2, atom -ErrorAction SilentlyContinue | ForEach-Object { $_.Id })
$root = [System.Windows.Automation.AutomationElement]::RootElement
$btn = New-Object System.Windows.Automation.PropertyCondition ([System.Windows.Automation.AutomationElement]::ControlTypeProperty), ([System.Windows.Automation.ControlType]::Button)
$seen = @{}
$deadline = (Get-Date).AddSeconds($Seconds)
while ((Get-Date) -lt $deadline) {
  $pids = @(Get-Process msedgewebview2, atom -ErrorAction SilentlyContinue | ForEach-Object { $_.Id })
  foreach ($w in $root.FindAll([System.Windows.Automation.TreeScope]::Children, [System.Windows.Automation.Condition]::TrueCondition)) {
    try { if ($pids -notcontains $w.Current.ProcessId) { continue } } catch { continue }
    try { $buttons = $w.FindAll([System.Windows.Automation.TreeScope]::Descendants, $btn) } catch { continue }
    foreach ($b in $buttons) {
      $name = $b.Current.Name
      if (-not $seen.ContainsKey($name)) { $seen[$name] = 1; "uia: кнопка «$name» в окне «$($w.Current.ClassName)»" }
      if ($name -match $re) {
        "uia: найдена «$name»"
        if ($Mode -eq 'click') {
          $b.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern).Invoke()
          "uia: нажата «$name»"
        }
        exit 0
      }
    }
  }
  Start-Sleep -Milliseconds 400
}
"uia: не найдена за $Seconds с"
exit 1

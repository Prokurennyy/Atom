# Step 0b: find a button in WebView2 engine windows (the "Save your password?" bubble) via UI Automation.
# Runs in Windows PowerShell 5.1 (System.Windows.Automation). ASCII only: PS 5.1 reads scripts as ANSI.
#   -Mode click: invoke the first matching button; find: only report.
# Prints "uia: ..." lines with button names only (never field values).
param([string]$Mode = 'find', [int]$Seconds = 10, [string]$Names = 'Save')
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes
$re = "^($Names)$"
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
      if (-not $seen.ContainsKey($name)) { $seen[$name] = 1; "uia: button '$name' in window class '$($w.Current.ClassName)'" }
      if ($name -match $re) {
        "uia: found '$name'"
        if ($Mode -eq 'click') {
          $b.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern).Invoke()
          "uia: clicked '$name'"
        }
        exit 0
      }
    }
  }
  Start-Sleep -Milliseconds 400
}
"uia: not found in $Seconds s"
exit 1

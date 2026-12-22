# Installer acceptance on a throwaway GitHub-hosted Windows machine. Test-only.
# Never opens a VPN connection: "connected" is simulated by holding sing-box.exe open.
# All account data below is fake (documentation addresses, .invalid host).
param(
  [Parameter(Mandatory)][ValidateSet('clean', 'upgrade', 'update', 'probe')][string]$Scenario,
  [Parameter(Mandatory)][string]$New,
  [string]$Old,
  [Parameter(Mandatory)][string]$Out
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
New-Item -ItemType Directory -Force $Out | Out-Null
$Dir = 'C:\Program Files\ofVPN'
$Exe = "$Dir\ofvpn.exe"
$Cfg = "$env:APPDATA\app.ofvpn.client"
$LocalCfg = "$env:LOCALAPPDATA\app.ofvpn.client"
$RunKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
$UninstKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\ofVPN'
$WvKey = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}'
$StartMenu = "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\ofVPN.lnk"
$Desktop = "$env:PUBLIC\Desktop\ofVPN.lnk"
$FakeBody = 'vless://00000000-0000-4000-8000-000000000001@192.0.2.10:443?encryption=none&security=tls&sni=node.example.invalid&type=tcp#AcceptanceNode'
$FakeUrl = 'https://sub.example.invalid/acceptance?token=fake-token'
if (-not (Test-Path $RunKey)) { New-Item $RunKey -Force | Out-Null }
$Results = [System.Collections.Generic.List[object]]::new()
$script:Shot = 0

Add-Type -AssemblyName System.Drawing, System.Windows.Forms, System.Security.Cryptography.ProtectedData
Add-Type @'
using System; using System.Collections.Generic; using System.Runtime.InteropServices; using System.Text;
public class Ctl { public IntPtr H; public int Id; public string Class; public string Text; public bool Enabled; public bool Visible; public long Style; }
public static class W {
  delegate bool EnumProc(IntPtr h, IntPtr l);
  [DllImport("user32.dll")] static extern bool EnumWindows(EnumProc p, IntPtr l);
  [DllImport("user32.dll")] static extern bool EnumChildWindows(IntPtr h, EnumProc p, IntPtr l);
  [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr h);
  [DllImport("user32.dll")] static extern bool IsWindowEnabled(IntPtr h);
  [DllImport("user32.dll")] static extern int GetDlgCtrlID(IntPtr h);
  [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
  [DllImport("user32.dll", CharSet=CharSet.Unicode)] static extern int GetClassNameW(IntPtr h, StringBuilder s, int n);
  [DllImport("user32.dll", EntryPoint="GetWindowLongPtrW")] static extern IntPtr GetWindowLongPtr(IntPtr h, int i);
  [DllImport("user32.dll", CharSet=CharSet.Unicode, EntryPoint="SendMessageTimeoutW")] static extern IntPtr SendText(IntPtr h, uint m, IntPtr w, StringBuilder l, uint f, uint t, out IntPtr r);
  [DllImport("user32.dll", EntryPoint="SendMessageTimeoutW")] static extern IntPtr SendT(IntPtr h, uint m, IntPtr w, IntPtr l, uint f, uint t, out IntPtr r);
  [DllImport("user32.dll", EntryPoint="PostMessageW")] public static extern bool Post(IntPtr h, uint m, IntPtr w, IntPtr l);
  public static string Text(IntPtr h) { var s = new StringBuilder(4096); IntPtr r; SendText(h, 0x000D, (IntPtr)4096, s, 2, 2000, out r); return s.ToString(); }
  public static string ComboItem(IntPtr h, int i) { var s = new StringBuilder(512); IntPtr r; SendText(h, 0x0148, (IntPtr)i, s, 2, 2000, out r); return s.ToString(); }
  public static long Msg(IntPtr h, uint m, long w, long l) { IntPtr r; SendT(h, m, (IntPtr)w, (IntPtr)l, 2, 3000, out r); return (long)r; }
  [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
  // What a dialog receives when its button is pressed. Unlike BM_CLICK it does not depend on focus.
  public static void Press(IntPtr dlg, int id, IntPtr btn) { SetForegroundWindow(dlg); Post(dlg, 0x0111, (IntPtr)id, btn); }
  [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern bool WaitNamedPipeW(string n, uint ms);
  [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern IntPtr CreateFileW(string n, uint a, uint s, IntPtr sa, uint d, uint f, IntPtr t);
  [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
  // The app's own connect sequence (WaitNamedPipe, then one open without a retry) from two threads at
  // once, as at app start. Sends nothing. Returns how often each Windows error came back.
  public static string PipeRace(string name, int rounds) {
    var seen = new SortedDictionary<string, int>(); var gate = new System.Threading.Barrier(2);
    System.Threading.ThreadStart one = () => { for (int i = 0; i < rounds; i++) { gate.SignalAndWait(); string r;
      if (!WaitNamedPipeW(name, 3000)) r = "wait error " + Marshal.GetLastWin32Error();
      else { var h = CreateFileW(name, 0xC0000000, 0, IntPtr.Zero, 3, 0x00110000, IntPtr.Zero); if (h == (IntPtr)(-1)) r = "open error " + Marshal.GetLastWin32Error(); else { r = "opened"; CloseHandle(h); } }
      lock (seen) { int n; seen.TryGetValue(r, out n); seen[r] = n + 1; } System.Threading.Thread.Sleep(20); } };
    var a = new System.Threading.Thread(one); var b = new System.Threading.Thread(one); a.Start(); b.Start(); a.Join(); b.Join();
    var o = new List<string>(); foreach (var k in seen) o.Add(k.Key + " x" + k.Value); return string.Join(", ", o); }
  static Ctl Info(IntPtr h) { var c = new StringBuilder(256); GetClassNameW(h, c, 256);
    return new Ctl { H = h, Id = GetDlgCtrlID(h), Class = c.ToString(), Text = Text(h), Enabled = IsWindowEnabled(h), Visible = IsWindowVisible(h), Style = (long)GetWindowLongPtr(h, -16) }; }
  public static List<Ctl> Top(int[] pids) { var l = new List<Ctl>(); var set = new HashSet<int>(pids);
    EnumWindows((h, p) => { uint pid; GetWindowThreadProcessId(h, out pid); if (set.Contains((int)pid) && IsWindowVisible(h)) l.Add(Info(h)); return true; }, IntPtr.Zero); return l; }
  public static List<Ctl> Kids(IntPtr w) { var l = new List<Ctl>(); EnumChildWindows(w, (h, p) => { l.Add(Info(h)); return true; }, IntPtr.Zero); return l; }

  [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)] struct CRED { public uint Flags, Type; public string Target, Comment; public long Written; public uint Size; public IntPtr Blob; public uint Persist, AttrCount; public IntPtr Attrs; public string Alias, User; }
  [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern bool CredWriteW(ref CRED c, uint f);
  [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern bool CredReadW(string t, uint ty, uint f, out IntPtr p);
  [DllImport("advapi32.dll")] static extern void CredFree(IntPtr p);
  public static void CredSet(string target, string value) { var b = Encoding.UTF8.GetBytes(value); var m = Marshal.AllocHGlobal(b.Length); Marshal.Copy(b, 0, m, b.Length);
    var c = new CRED { Type = 1, Target = target, User = "ofVPN", Size = (uint)b.Length, Blob = m, Persist = 2 };
    bool ok = CredWriteW(ref c, 0); int e = Marshal.GetLastWin32Error(); Marshal.FreeHGlobal(m); if (!ok) throw new Exception("CredWrite " + e); }
  public static string CredGet(string target) { IntPtr p; if (!CredReadW(target, 1, 0, out p)) return null; var c = Marshal.PtrToStructure<CRED>(p); var b = new byte[c.Size]; Marshal.Copy(c.Blob, b, 0, b.Length); CredFree(p); return Encoding.UTF8.GetString(b); }
}
'@

function Say($m) { Write-Host "[$(Get-Date -Format HH:mm:ss)] $m" }
function Add-Result([int]$Id, [string]$Name, [bool]$Pass, $Detail) {
  $d = if ($Detail -is [string]) { $Detail } else { $Detail | ConvertTo-Json -Compress -Depth 6 }
  $Results.Add([ordered]@{ id = $Id; name = $Name; pass = $Pass; detail = $d })
  $level = if ($Pass) { 'notice' } else { 'error' }
  Write-Host "::$level title=#$Id $(if ($Pass) {'PASS'} else {'FAIL'}) $Name::$($d -replace '%','%25' -replace "`r",'' -replace "`n",'%0A')"
}
function Case([int]$Id, [string]$Name, [scriptblock]$Body) {
  Say "=== #$Id $Name"
  try { $r = & $Body; Add-Result $Id $Name ([bool]$r.ok) $r.info }
  catch { Add-Result $Id $Name $false "script error: $($_.Exception.Message) @ line $($_.InvocationInfo.ScriptLineNumber)" }
}
function Snap([string]$Name) {
  try {
    $b = [System.Windows.Forms.SystemInformation]::VirtualScreen
    $bmp = [System.Drawing.Bitmap]::new($b.Width, $b.Height)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.CopyFromScreen($b.Left, $b.Top, 0, 0, $bmp.Size)
    $script:Shot++
    $bmp.Save((Join-Path $Out ('{0:d2}-{1}.png' -f $script:Shot, $Name)))
    # A small copy goes to the log, so the pages can be reviewed without the artifact.
    $tw = 760; $th = [int]($b.Height * $tw / $b.Width); $t = [System.Drawing.Bitmap]::new($bmp, $tw, $th); $ms = [IO.MemoryStream]::new()
    $t.Save($ms, [System.Drawing.Imaging.ImageFormat]::Jpeg)
    Write-Host "SHOT $('{0:d2}' -f $script:Shot)-$Name $([Convert]::ToBase64String($ms.ToArray()))"
    $t.Dispose(); $g.Dispose(); $bmp.Dispose()
  } catch { Say "screenshot failed: $($_.Exception.Message)" }
}

# Drives a visible NSIS (un)installer. $Decide maps dialog text to a button id (1 OK, 2 Cancel,
# 3 Abort, 4 Retry, 5 Ignore). Unknown message boxes are cancelled and reported.
function Drive([string]$File, [string[]]$Arguments, [string]$Label, [System.Collections.IDictionary]$Decide, [string]$Check = '', [int]$TimeoutSec = 150) {
  $sp = @{ FilePath = $File; PassThru = $true }
  if ($Arguments) { $sp.ArgumentList = $Arguments }
  $p = Start-Process @sp
  $null = $p.Handle
  $log = [System.Collections.Generic.List[string]]::new(); $seen = @{}; $unknown = $false; $aborted = $false
  $until = (Get-Date).AddSeconds($TimeoutSec); $idle = 0; $lastPage = ''; $same = 0
  while ((Get-Date) -lt $until) {
    $pids = @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.Id -eq $p.Id -or $_.ProcessName -match '^(Un|Au)(_|$)' -or $_.ProcessName -eq 'uninstall' -or $_.Path -like '*~nsu*' } | ForEach-Object Id)
    if (-not $pids) { $idle++; if ($idle -gt $(if ($log.Count) { 6 } else { 40 })) { $log.Add("no window; recent processes: $((Get-Process | Where-Object { $_.StartTime -gt (Get-Date).AddMinutes(-1) } | ForEach-Object { "$($_.ProcessName)=$($_.Path)" }) -join '; ')"); break }; Start-Sleep -Milliseconds 500; continue }
    $idle = 0
    $wins = [W]::Top([int[]]$pids) | Where-Object Class -eq '#32770'
    $boxes = @(); $wizard = $null
    foreach ($w in $wins) {
      $kids = [W]::Kids($w.H)
      if ($kids | Where-Object { $_.Id -eq 3 -and $_.Class -eq 'Button' -and ($kids | Where-Object { $_.Class -eq '#32770' -or $_.Id -eq 1028 }) }) { $wizard = @{ w = $w; k = $kids } }
      elseif ($kids | Where-Object { $_.Id -in 1028, 1256 }) { $wizard = @{ w = $w; k = $kids } }
      else { $boxes += @{ w = $w; k = $kids } }
    }
    if ($boxes) {
      $b = $boxes[0]
      $combo = $b.k | Where-Object Class -eq 'ComboBox' | Select-Object -First 1
      $text = (($b.k | Where-Object { $_.Class -eq 'Static' } | ForEach-Object Text) -join ' ').Trim()
      if ($combo) {
        $n = [W]::Msg($combo.H, 0x0146, 0, 0)
        $items = 0..($n - 1) | ForEach-Object { [W]::ComboItem($combo.H, $_) }
        $i = 0..($n - 1) | Where-Object { $items[$_] -notmatch 'English' } | Select-Object -First 1
        $null = [W]::Msg($combo.H, 0x014E, $i, 0)
        $log.Add("language: [$($items -join ' | ')] -> $($items[$i])"); Snap "$Label-language"
        [W]::Press($b.w.H, 1, ($b.k | Where-Object Id -eq 1).H)
      } else {
        $btn = $null
        foreach ($k in $Decide.Keys) { if ($text -match $k) { $btn = $Decide[$k]; break } }
        if ($null -eq $btn) {
          # A splash banner has no buttons: just wait for it.
          if (-not ($b.k | Where-Object Class -eq 'Button')) { if (-not $seen[$text]) { $seen[$text] = 1; $log.Add("banner: $text"); Snap "$Label-banner" }; Start-Sleep 1; continue }
          $unknown = $true; $btn = 2
        }
        Snap "$Label-dialog"
        $log.Add("dialog: $($text -replace '\s+',' ') -> button $btn")
        $h = $b.k | Where-Object { $_.Id -eq $btn -and $_.Class -eq 'Button' } | Select-Object -First 1
        if (-not $h) { $h = $b.k | Where-Object Class -eq 'Button' | Select-Object -First 1 }
        [W]::Press($b.w.H, $h.Id, $h.H)
        if ($btn -in 2, 3) { $aborted = $true }
      }
      Start-Sleep -Milliseconds 1200; continue
    }
    if ($wizard) {
      $page = (($wizard.k | Where-Object { $_.Visible -and $_.Class -match 'Static|RichEdit' } | ForEach-Object Text) -join ' ') -replace '\s+', ' '
      $next = $wizard.k | Where-Object { $_.Id -eq 1 -and $_.Class -eq 'Button' } | Select-Object -First 1
      $close = $wizard.k | Where-Object { $_.Id -eq 2 -and $_.Class -eq 'Button' } | Select-Object -First 1
      foreach ($c in ($wizard.k | Where-Object { $_.Class -eq 'Button' -and $_.Visible -and ($_.Style -band 0xF) -in 2, 3 })) {
        $on = [W]::Msg($c.H, 0x00F0, 0, 0) -eq 1
        if ($on -and $c.Text -match '运行|Run ') { $null = [W]::Msg($c.H, 0x00F1, 0, 0); $log.Add("unchecked: $($c.Text)") }
        if ($Check -and -not $on -and $c.Text -match $Check) { $null = [W]::Msg($c.H, 0x00F1, 1, 0); $log.Add("checked: $($c.Text)") }
      }
      if ($next -and $next.Enabled -and $next.Visible) {
        Start-Sleep -Milliseconds 700
        Snap "$Label-page"; $log.Add("page: $($page.Substring(0, [Math]::Min(160, $page.Length))) -> [$($next.Text)]")
        [W]::Press($wizard.w.H, 1, $next.H)
        if ($page -eq $lastPage) { $same++; if ($same -ge 8) { $log.Add('STUCK: the page did not react to its button'); break } } else { $same = 0; $lastPage = $page }
        Start-Sleep -Milliseconds 1200; continue
      }
      if ($aborted -and $close -and $close.Enabled) { Snap "$Label-stopped"; $log.Add("stopped page -> [$($close.Text)]"); [W]::Press($wizard.w.H, 2, $close.H); Start-Sleep -Milliseconds 1200 }
    }
    Start-Sleep -Milliseconds 500
  }
  $timedOut = -not $p.HasExited
  if ($timedOut) {
    Snap "$Label-timeout"; $log.Add('TIMEOUT')
    foreach ($w in [W]::Top([int[]]@($p.Id))) { $log.Add("open window: $($w.Class) '$($w.Text)'"); [W]::Kids($w.H) | ForEach-Object { $log.Add("   $($_.Class) id=$($_.Id) enabled=$($_.Enabled) visible=$($_.Visible) '$($_.Text)'") } }
    $p.Kill()
  }
  $code = if ($timedOut) { -1 } else { $p.ExitCode }
  Say "$Label exit=$code"; $log | ForEach-Object { Say "   $_" }
  [pscustomobject]@{ code = $code; log = $log; text = ($log -join "`n"); unknown = $unknown }
}

function Quiet([string]$File, [string]$Arguments) { $p = Start-Process $File -ArgumentList $Arguments -PassThru -Wait; $p.ExitCode }
function RegValue($k, $n) { (Get-ItemProperty $k -ErrorAction SilentlyContinue).$n }
function Creds { @(cmdkey /list | Select-String 'ofVPN/' | ForEach-Object { $_.Line.Trim() }) }
function ServiceInfo {
  $s = Get-CimInstance Win32_Service -Filter "Name='ofVPNCore'"
  if (-not $s) { return $null }
  [ordered]@{ state = $s.State; start = $s.StartMode; account = $s.StartName; path = $s.PathName; owner = RegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\ofVPNCore\Parameters' 'OwnerSid' }
}
function ServiceOk($s) { $s -and $s.state -eq 'Running' -and $s.start -eq 'Auto' -and $s.path -like "*$Dir\ofvpn-service.exe*" }
function Target($lnk) { if (Test-Path $lnk) { (New-Object -ComObject WScript.Shell).CreateShortcut($lnk).TargetPath } }
function Online { try { (Invoke-WebRequest 'https://api.github.com/zen' -TimeoutSec 20 -Headers @{ 'User-Agent' = 'installer-test' }).StatusCode -lt 500 } catch { $null -ne $_.Exception.Response } }
function StopApp { Get-Process ofvpn -ErrorAction SilentlyContinue | Stop-Process -Force; Start-Sleep 2 }
function OpenApp([string]$Label, [string[]]$Arguments) {
  $sp = @{ FilePath = $Exe; PassThru = $true }; if ($Arguments) { $sp.ArgumentList = $Arguments }
  $p = Start-Process @sp; Start-Sleep 15
  $alive = -not $p.HasExited
  $wins = if ($alive) { @([W]::Top([int[]]@($p.Id)) | Where-Object { $_.Text -eq 'ofVPN' }).Count } else { 0 }
  Snap "$Label-app"; StopApp
  [pscustomobject]@{ alive = $alive; windows = $wins }
}
function InstallService { Quiet "$Dir\ofvpn-service.exe" "install --user-sid $([Security.Principal.WindowsIdentity]::GetCurrent().User.Value)" }
function Hold { [IO.File]::Open("$Dir\sing-box.exe", 'Open', 'Read', 'Read') }
function Hashes { $h = [ordered]@{}; Get-ChildItem $Dir -Recurse -File | Where-Object FullName -notlike '*\core-data\*' | Sort-Object FullName | ForEach-Object { $h[$_.FullName.Substring($Dir.Length)] = (Get-FileHash $_.FullName).Hash }; $h | ConvertTo-Json -Compress }

function Seed {
  New-Item -ItemType Directory -Force $Cfg | Out-Null
  [ordered]@{
    theme = 'dark'; uiStyle = 'classic'; language = 'zh-CN'; autostart = $true; autoConnectOnStart = $false; autoCheckUpdate = $false; schedule = 'weekly'
    selected = 'AcceptanceNode'
    sources = @(@{ id = 'accept1'; name = '验收订阅'; kind = 'self'; origin = 'url'; format = 'links'; enabled = $true; inAuto = $true; nodeCount = 1; updatedAt = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() })
    routing = @{ cnDirect = $false; rules = @(); groups = @() }
    traffic = @{ mode = 'proxy'; proxyPort = 17890; allowLan = $false; ipv6 = $false }
    dns = @{ remote = 'google'; cn = 'dnspod'; fakeip = $false; hijack = $true }
  } | ConvertTo-Json -Depth 8 | Set-Content "$Cfg\settings.json" -Encoding utf8NoBOM
  $enc = [Security.Cryptography.ProtectedData]::Protect([Text.Encoding]::UTF8.GetBytes($FakeBody), [Text.Encoding]::UTF8.GetBytes('ofVPN-secret-store-v1'), 'CurrentUser')
  @{ 'source.accept1.body' = [Convert]::ToBase64String($enc) } | ConvertTo-Json | Set-Content "$Cfg\cache.dpapi.json" -Encoding utf8NoBOM
  [W]::CredSet('ofVPN/source.accept1.url', $FakeUrl)
  [W]::CredSet('ofVPN/isp_password', 'fake-password')
  Set-ItemProperty $RunKey -Name ofVPN -Value "`"$Exe`" --tray"
}
function SettingsView {
  $s = Get-Content "$Cfg\settings.json" -Raw | ConvertFrom-Json
  [ordered]@{ theme = $s.theme; language = $s.language; autostart = $s.autostart; autoConnect = $s.autoConnectOnStart; selected = $s.selected
    source = "$($s.sources[0].id)/$($s.sources[0].name)/$($s.sources[0].enabled)"; sources = @($s.sources).Count; cnDirect = $s.routing.cnDirect
    mode = $s.traffic.mode; port = $s.traffic.proxyPort; ipv6 = $s.traffic.ipv6; dns = "$($s.dns.remote)/$($s.dns.cn)/$($s.dns.fakeip)/$($s.dns.hijack)" } | ConvertTo-Json -Compress
}
function SecretsOk {
  $m = Get-Content "$Cfg\cache.dpapi.json" -Raw | ConvertFrom-Json
  $raw = [Security.Cryptography.ProtectedData]::Unprotect([Convert]::FromBase64String($m.'source.accept1.body'), [Text.Encoding]::UTF8.GetBytes('ofVPN-secret-store-v1'), 'CurrentUser')
  $n = [Text.Encoding]::UTF8.GetString($raw) -eq $FakeBody
  $u = [W]::CredGet('ofVPN/source.accept1.url') -eq $FakeUrl
  $p = [W]::CredGet('ofVPN/isp_password') -eq 'fake-password'
  @{ ok = $n -and $u -and $p; info = "node cache=$n subscription url=$u password=$p" }
}
function Setup051 {
  $c = Quiet $Old '/S'
  if ($c -ne 0 -or (RegValue $UninstKey 'DisplayVersion') -ne '0.5.1') { throw "0.5.1 setup failed: exit $c" }
  $s = InstallService; if ($s -ne 0) { throw "0.5.1 service install failed: $s" }
  Start-Sleep 3; Seed
  $script:BeforeSettings = SettingsView
  $a = OpenApp '051'
  if (-not $a.alive) { throw '0.5.1 app did not stay open' }
  if ((SettingsView) -ne $script:BeforeSettings) { throw "0.5.1 did not accept the seeded settings: $(SettingsView)" }
  $script:BeforeService = ServiceInfo
  Say "0.5.1 ready: $($script:BeforeService | ConvertTo-Json -Compress)"
}

$Up = [ordered]@{ '可以直接升级|安装 ofVPN 0' = 1; '仍处于连接状态' = 2 }

switch ($Scenario) {
  'clean' {
    $ver = RegValue $WvKey 'pv'; Say "WebView2 before: $ver"
    $how = 'runtime uninstalled'
    $inst = Get-ChildItem "${env:ProgramFiles(x86)}\Microsoft\EdgeWebView\Application\*\Installer\setup.exe" -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($inst) { Say "WebView2 uninstall exit: $(Quiet $inst.FullName '--uninstall --msedgewebview --system-level --verbose-logging --force-uninstall')"; Start-Sleep 5 }
    if (RegValue $WvKey 'pv') { Remove-ItemProperty $WvKey -Name pv; $how = 'only the registry version was hidden' }
    if (RegValue 'HKCU:\Software\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}' 'pv') { throw 'per-user WebView2 present' }

    Case 2 'no WebView2, Cancel' {
      $r = Drive $New @() 'wv-cancel' ([ordered]@{ '缺少 Microsoft Edge WebView2' = 2 })
      @{ ok = $r.code -eq 2 -and -not $r.unknown -and $r.text -match '缺少 Microsoft' -and -not (Test-Path $Dir) -and -not (Test-Path $UninstKey)
        info = "setup: $how; exit=$($r.code); dir=$(Test-Path $Dir); uninstall entry=$(Test-Path $UninstKey)`n$($r.text)" }
    }
    $script:first = $null
    Case 3 'no WebView2, OK downloads it and continues' {
      $script:first = Drive $New @() 'wv-ok' ([ordered]@{ '缺少 Microsoft Edge WebView2' = 1 }) -TimeoutSec 600
      $v = RegValue $WvKey 'pv'
      @{ ok = $first.code -eq 0 -and -not $first.unknown -and [bool]$v; info = "setup: $how; exit=$($first.code); WebView2 after=$v`n$($first.text)" }
    }
    Case 1 'clean install' {
      $v = RegValue $UninstKey 'DisplayVersion'; $t = Target $StartMenu; $a = OpenApp 'clean'
      @{ ok = $first.code -eq 0 -and $v -eq '0.6.0' -and $t -eq $Exe -and $a.alive -and $a.windows -ge 1 -and (Get-FileHash "$Dir\sing-box.exe").Hash -eq '60b7336156e510111d69ebe58a82d3cef4f96450ee1c4aa65927bd2c4bf4f663' -and $first.text -match 'Chinese|中文|简体'
        info = "version=$v; sing-box=$((Get-FileHash "$Dir\sing-box.exe").Hash); start menu=$t; app alive=$($a.alive) windows=$($a.windows)" }
    }
    Case 4 'service registration' {
      $before = ServiceInfo; $c = InstallService; Start-Sleep 3; $s = ServiceInfo
      @{ ok = -not $before -and $c -eq 0 -and (ServiceOk $s); info = "before=$(if ($before) {'present'} else {'none'}); install exit=$c; $($s | ConvertTo-Json -Compress)" }
    }
  }
  'upgrade' {
    Setup051
    Case 6 'upgrade while connected (simulated), Cancel' {
      $h0 = Hashes; $lock = Hold
      try { $r = Drive $New @() 'connected' $Up } finally { $lock.Dispose() }
      $a = OpenApp 'after-cancel'; $v = RegValue $UninstKey 'DisplayVersion'
      @{ ok = $r.text -match '仍处于连接状态' -and -not $r.unknown -and $v -eq '0.5.1' -and (Hashes) -eq $h0 -and $a.alive -and (ServiceOk (ServiceInfo))
        info = "exit=$($r.code); version=$v; files unchanged=$((Hashes) -eq $h0); app alive=$($a.alive)`n$($r.text)" }
    }
    Remove-Item $Desktop -ErrorAction SilentlyContinue
    Case 7 'manual upgrade 0.5.1 -> 0.6.0' {
      $r = Drive $New @() 'upgrade' $Up; $v = RegValue $UninstKey 'DisplayVersion'
      @{ ok = $r.code -eq 0 -and -not $r.unknown -and $v -eq '0.6.0' -and $r.text -match '检测到已安装 ofVPN 0\.5\.1'; info = "exit=$($r.code); version=$v`n$($r.text)" }
    }
    $svcAfter = ServiceInfo
    $appAfter = OpenApp 'upgraded'
    Case 8 'settings kept' { $n = SettingsView; @{ ok = $n -eq $BeforeSettings -and $appAfter.alive -and $appAfter.windows -ge 1; info = "after opening 0.6.0: $n; app alive=$($appAfter.alive)" } }
    Case 9 'subscription, node, password kept' { SecretsOk }
    Case 10 'service kept' { @{ ok = (ServiceOk $svcAfter) -and $svcAfter.owner -eq $BeforeService.owner; info = @{ before = $BeforeService; after = $svcAfter } } }
    Case 12 'deleted desktop shortcut stays deleted' { $t = Target $StartMenu; @{ ok = -not (Test-Path $Desktop) -and $t -eq $Exe; info = "desktop=$(Test-Path $Desktop); start menu=$t" } }
    Case 15 'autostart entry kept (no real reboot)' {
      $v = RegValue $RunKey 'ofVPN'; $a = OpenApp 'tray' @('--tray')
      @{ ok = $v -eq "`"$Exe`" --tray" -and $a.alive -and $a.windows -eq 0; info = "Run=$v; started with --tray: alive=$($a.alive) visible windows=$($a.windows)" }
    }
    Case 14 'repair with the same installer' {
      $o = (ServiceInfo).owner; $r = Drive $New @() 'repair' $Up; $s = ServiceInfo; $sec = SecretsOk
      @{ ok = $r.code -eq 0 -and -not $r.unknown -and (RegValue $UninstKey 'DisplayVersion') -eq '0.6.0' -and (ServiceOk $s) -and $s.owner -eq $o -and (SettingsView) -eq $BeforeSettings -and $sec.ok; info = "exit=$($r.code); $($sec.info)`n$($r.text)" }
    }
    Case 17 'autostart off stays off after repair (no real reboot)' {
      $j = Get-Content "$Cfg\settings.json" -Raw | ConvertFrom-Json; $j.autostart = $false; $j | ConvertTo-Json -Depth 20 | Set-Content "$Cfg\settings.json" -Encoding utf8NoBOM
      Remove-ItemProperty $RunKey -Name ofVPN
      $r = Drive $New @() 'repair-off' $Up; $a = OpenApp 'off'; $v = RegValue $RunKey 'ofVPN'
      $on = (Get-Content "$Cfg\settings.json" -Raw | ConvertFrom-Json).autostart
      @{ ok = $r.code -eq 0 -and $a.alive -and -not $v -and -not $on; info = "exit=$($r.code); Run=$v; setting=$on" }
    }
    Set-ItemProperty $RunKey -Name ofVPN -Value "`"$Exe`" --tray"
    Case 18 'uninstall while connected (simulated), Abort' {
      $h0 = Hashes; $lock = Hold
      try { $r = Drive "$Dir\uninstall.exe" @() 'un-abort' ([ordered]@{ '仍处于连接状态' = 3 }) } finally { $lock.Dispose() }
      @{ ok = $r.text -match '仍处于连接状态' -and -not $r.unknown -and (Hashes) -eq $h0 -and (ServiceOk (ServiceInfo)) -and (RegValue $RunKey 'ofVPN'); info = "files unchanged=$((Hashes) -eq $h0)`n$($r.text)" }
    }
    Case 19 'uninstall, keep data' {
      $r = Drive "$Dir\uninstall.exe" @() 'uninstall' ([ordered]@{}); Start-Sleep 3
      netsh wfp show filters file="$Out\wfp.xml" | Out-Null
      $f = @(Select-String -Path "$Out\wfp.xml" -Pattern 'ofvpn' -ErrorAction SilentlyContinue).Count; Remove-Item "$Out\wfp.xml" -ErrorAction SilentlyContinue
      $left = [ordered]@{ service = [bool](ServiceInfo); dir = Test-Path $Dir; entry = Test-Path $UninstKey; run = [bool](RegValue $RunKey 'ofVPN'); startMenu = Test-Path $StartMenu; desktop = Test-Path $Desktop
        clash = Test-Path 'HKLM:\SOFTWARE\Classes\clash'; ofvpn = Test-Path 'HKLM:\SOFTWARE\Classes\ofvpn'; firewallFilters = $f }
      $gone = -not ($left.Values | Where-Object { $_ }); $kept = Test-Path "$Cfg\settings.json"; $net = Online
      @{ ok = $gone -and $kept -and $net -and -not $r.unknown; info = "leftovers=$($left | ConvertTo-Json -Compress); settings kept=$kept; network=$net`n$($r.text)" }
    }
  }
  'update' {
    Setup051
    Case 13 'in-app style update (/UPDATE)' {
      $r = Drive $New @('/UPDATE') 'update' $Up; $s = ServiceInfo; $a = OpenApp 'updated'; $sec = SecretsOk; $v = RegValue $UninstKey 'DisplayVersion'
      @{ ok = $r.code -eq 0 -and -not $r.unknown -and $v -eq '0.6.0' -and (ServiceOk $s) -and $s.owner -eq $BeforeService.owner -and (SettingsView) -eq $BeforeSettings -and $sec.ok -and $a.alive -and (RegValue $RunKey 'ofVPN')
        info = "exit=$($r.code); version=$v; $($sec.info); settings same=$((SettingsView) -eq $BeforeSettings); service=$($s | ConvertTo-Json -Compress)`n$($r.text)" }
    }
    Case 20 'uninstall and delete app data' {
      $r = Drive "$Dir\uninstall.exe" @() 'purge' ([ordered]@{}) -Check '数据|data'; Start-Sleep 3
      $c = Creds
      @{ ok = $r.text -match 'checked:' -and -not (Test-Path $Cfg) -and -not (Test-Path $LocalCfg) -and $c.Count -eq 0
        info = "exit=$($r.code); roaming=$(Test-Path $Cfg); local=$(Test-Path $LocalCfg); credentials left=[$($c -join '; ')]`n$($r.text)" }
    }
  }
}
if ($Scenario -eq 'probe') {
  # Why did 0.6.0 say the service is not running while Windows says it is? The app asks once at
  # start and again after 30 s, so a wrong first answer stays visible that long.
  function Launches([string]$Label, [int]$Count) {
    foreach ($i in 1..$Count) {
      $p = Start-Process $Exe -PassThru; Start-Sleep 9; Snap "$Label-$i"; Say "$Label-$i service=$((ServiceInfo).state)"
      if ($i -eq $Count) { Start-Sleep 32; Snap "$Label-$i-after-41s" }
      if (-not $p.HasExited) { $p.Kill() }; Start-Sleep 2
    }
  }
  function Logs($Label) { foreach ($f in @("$Dir\core-data\service.log") + @(Get-ChildItem $Cfg, $LocalCfg -Recurse -Filter *.log -ErrorAction SilentlyContinue | ForEach-Object FullName)) { Say "--- $Label $f"; Get-Content $f -Tail 40 -ErrorAction SilentlyContinue | ForEach-Object { Say "   $_" } } }
  Setup051
  Launches 'old' 10
  Say "pipe race 0.5.1: $([W]::PipeRace('\\.\pipe\ofvpn-core', 200))"
  $r = Drive $New @() 'upgrade' $Up; Say "upgrade exit=$($r.code) service=$((ServiceInfo).state)"
  Launches 'new' 12
  Logs 'before race'
  Say "pipe race 0.6.0: $([W]::PipeRace('\\.\pipe\ofvpn-core', 200))"
  Logs 'after race'
}
$Results | ConvertTo-Json -Depth 6 | Set-Content "$Out\results-$Scenario.json"
$bad = @($Results | Where-Object { -not $_.pass }).Count
Say "$Scenario done: $($Results.Count - $bad) passed, $bad failed"
if ($bad) { exit 1 }

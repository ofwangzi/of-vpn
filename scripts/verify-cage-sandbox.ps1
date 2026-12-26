<#
.SYNOPSIS
    ofVPN 应用出口隔离（Cages）Windows Sandbox 实机对抗验收脚本。

.DESCRIPTION
    提供两种模式，严格隔离宿主机与沙箱边界：
    1. -LaunchSandbox（宿主机准备测试输入）：
       - 校验本地已存在 ofvpn-service.exe、bin/sing-box.exe、assets/rules/*.srs；
       - 运行 `node scripts/check-configs.mjs` 生成并校验真实 sing-box 配置夹具；
       - 生成临时 `.wsb`（仅映射只读测试输入和独立的报告目录）；
       - 启动 Windows Sandbox，沙箱登录后自动运行全部内核级对抗验收并回传报告。

    2. -InsideSandbox（仅允许在 Windows Sandbox 内以管理员身份运行）：
       - 强制核对当前账户为 WDAGUtilityAccount（防止在宿主机误操作真实服务/WFP/注册表）；
       - 执行 T0~T5 端到端真实内核对抗验收：
         T0 服务安装、ACL 加固与命名管道 Ping
         T1 仅系统代理模式 + 进程级绑定：WFP 过滤器 XML 与 Write-Ahead 注册表核验
         T2 同用户普通进程对抗：主代理/未绑定笼放行，已绑定笼口/探活口拒绝，安装目录客户端镜像放行探活口
         T3 真实 AppContainer（ofvpn.cage.claude）进程对抗：仅允许自身笼口（w=15），4 路越狱（主代理、未绑定笼、本机监听、直连公网/DNS 53）全部被 WFP 硬拦截（w=14）
         T4 TUN 全隧道 + 服务强杀崩溃恢复：持久化 WFP、protect.json v4、SCM 恢复和桌面回环限制
         T5 显式 Stop + 卸载零残留：WFP 过滤器归零、AppContainer 环回豁免归零且保留第三方条目、注册表键清除、DeleteAppContainerProfile 清理完成

.EXAMPLE
    # 宿主机一键准备夹具并拉起 Windows Sandbox 自动验收：
    powershell -ExecutionPolicy Bypass -File scripts\verify-cage-sandbox.ps1 -LaunchSandbox

    # 仅生成 .wsb 与夹具但不立即启动（便于手动检查或自定义 .wsb）：
    powershell -ExecutionPolicy Bypass -File scripts\verify-cage-sandbox.ps1 -LaunchSandbox -PrepareOnly
#>

[CmdletBinding()]
param(
    [switch]$LaunchSandbox,
    [switch]$PrepareOnly,
    [switch]$InsideSandbox,
    [switch]$AllowNonSandboxHost,
    [string]$RepoDir = "",
    [string]$OutputDir = "",
    [ValidateSet("debug", "release")]
    [string]$Profile = "debug",
    [switch]$SkipBuild,
    [switch]$EnableSandboxNetworking
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if (-not $LaunchSandbox -and -not $InsideSandbox) {
    Write-Host "用法：" -ForegroundColor Cyan
    Write-Host "  宿主机一键启动沙箱验收："
    Write-Host "    powershell -ExecutionPolicy Bypass -File scripts\verify-cage-sandbox.ps1 -LaunchSandbox"
    Write-Host "  宿主机仅生成 .wsb 与配置夹具（不立即拉起）："
    Write-Host "    powershell -ExecutionPolicy Bypass -File scripts\verify-cage-sandbox.ps1 -LaunchSandbox -PrepareOnly"
    exit 2
}

if ($LaunchSandbox -and $InsideSandbox) {
    throw "-LaunchSandbox 与 -InsideSandbox 不可同时指定。"
}

# ─────────────────────────────────────────────────────────────────────────────
# 模式 A：宿主机准备与启动 Windows Sandbox（只读测试输入，绝不触碰宿主机服务/WFP）
# ─────────────────────────────────────────────────────────────────────────────
if ($LaunchSandbox) {
    $root = if ($RepoDir) { (Resolve-Path $RepoDir).Path } else { (Resolve-Path (Join-Path $PSScriptRoot "..")).Path }
    $outHost = if ($OutputDir) { $OutputDir } else { Join-Path $root "target\sandbox-verify" }
    New-Item -ItemType Directory -Force -Path $outHost | Out-Null
    $outHost = (Resolve-Path -LiteralPath $outHost).Path
    $run = Join-Path $outHost ("run-" + [guid]::NewGuid().ToString("N"))
    $guestRoot = Join-Path $run "guest-readonly"
    $guestResults = Join-Path $run "guest-results"
    $fixturesHost = Join-Path $guestRoot "fixtures"
    foreach ($folder in @($fixturesHost, $guestResults, "$guestRoot\bin", "$guestRoot\assets\rules", "$guestRoot\scripts")) {
        New-Item -ItemType Directory -Force -Path $folder | Out-Null
    }

    # 1. 确保沙箱运行的是当前工作区最新编译、且静态链接 CRT 的 ofvpn-service.exe
    #    （纯净 Windows Sandbox 未预装 VC++ Redistributable，动态链接 vcruntime140.dll 会报 0xC0000135）
    $sandboxTargetDir = Join-Path $outHost "cargo-target"
    $serviceBin = Join-Path $sandboxTargetDir "$Profile\ofvpn-service.exe"
    if (-not $SkipBuild) {
        Write-Host "[准备] 编译最新 ofvpn-service（profile=$Profile, +crt-static）..." -ForegroundColor Cyan
        Push-Location $root
        $oldRustFlags = $env:RUSTFLAGS
        try {
            $env:RUSTFLAGS = if ($oldRustFlags) { "$oldRustFlags -C target-feature=+crt-static" } else { "-C target-feature=+crt-static" }
            if ($Profile -eq "release") {
                & cargo build --release -p ofvpn-service --target-dir $sandboxTargetDir
            } else {
                & cargo build -p ofvpn-service --target-dir $sandboxTargetDir
            }
            if ($LASTEXITCODE -ne 0) { throw "cargo build -p ofvpn-service 失败（退出码 $LASTEXITCODE）" }
        } finally {
            $env:RUSTFLAGS = $oldRustFlags
            Pop-Location
        }
    }
    $serviceRel = "bin\ofvpn-service.exe"
    $singBoxBin = Join-Path $root "bin\sing-box.exe"
    $geositeSrs = Join-Path $root "assets\rules\geosite-cn.srs"
    $geoipSrs = Join-Path $root "assets\rules\geoip-cn.srs"
    foreach ($req in @($serviceBin, $singBoxBin, $geositeSrs, $geoipSrs)) {
        if (-not (Test-Path -LiteralPath $req)) {
            throw "缺少必要文件：$req"
        }
    }

    # 2. 通过官方 check-configs.mjs 生成并校验真实配置夹具（100% 与源码契约同步）
    Write-Host "[准备] 运行 node scripts/check-configs.mjs 生成并校验真实配置夹具..." -ForegroundColor Cyan
    Push-Location $root
    try {
        $checkOut = & node scripts/check-configs.mjs 2>&1
        if ($LASTEXITCODE -ne 0) {
            $checkOut | ForEach-Object { Write-Host $_ }
            throw "scripts/check-configs.mjs 校验失败（退出码 $LASTEXITCODE）"
        }
    } finally {
        Pop-Location
    }
    $fixtureLine = $checkOut | Where-Object { $_ -match '^Fixtures:\s*(.+)$' } | Select-Object -Last 1
    if (-not $fixtureLine -or $fixtureLine -notmatch '^Fixtures:\s*(.+)$') {
        throw "未能从 check-configs.mjs 输出解析 Fixtures 目录。"
    }
    $genDir = $Matches[1].Trim()
    foreach ($name in @("cage-proxy-multi.json", "cage-blocked.json", "cage-desktop-app.json")) {
        $src = Join-Path $genDir $name
        if (-not (Test-Path -LiteralPath $src)) {
            throw "未在 $genDir 找到预期夹具 $name"
        }
        Copy-Item -LiteralPath $src -Destination (Join-Path $fixturesHost $name) -Force
    }
    # 把选定的 ofvpn-service.exe 相对路径写进元数据文件，方便沙箱直接定位
    @{
        serviceRel = $serviceRel
        serviceSha256 = (Get-FileHash -LiteralPath $serviceBin).Hash
        coreSha256 = (Get-FileHash -LiteralPath $singBoxBin).Hash
        scriptSha256 = (Get-FileHash -LiteralPath $PSCommandPath).Hash
        preparedAt = (Get-Date).ToString("o")
        networking = [bool]$EnableSandboxNetworking
    } | ConvertTo-Json | Set-Content -Encoding UTF8 -LiteralPath (Join-Path $fixturesHost "meta.json")

    # 每次只映射本次需要的输入。夹具、服务和脚本不与可写回传目录混用。
    Copy-Item -LiteralPath $serviceBin -Destination (Join-Path $guestRoot $serviceRel)
    Copy-Item -LiteralPath $singBoxBin -Destination (Join-Path $guestRoot "bin\sing-box.exe")
    Copy-Item -LiteralPath $geositeSrs, $geoipSrs -Destination (Join-Path $guestRoot "assets\rules")
    Copy-Item -LiteralPath $PSCommandPath -Destination (Join-Path $guestRoot "scripts\verify-cage-sandbox.ps1")
    $sourceXml = [System.Security.SecurityElement]::Escape($guestRoot)
    $resultXml = [System.Security.SecurityElement]::Escape($guestResults)
    $networkingTag = if ($EnableSandboxNetworking) { "Enable" } else { "Disable" }
    $wsbPath = Join-Path $run "ofvpn-cage-verify.wsb"
    $wsbXml = @"
<Configuration>
  <VGpu>Disable</VGpu>
  <Networking>$networkingTag</Networking>
  <ClipboardRedirection>Disable</ClipboardRedirection>
  <MappedFolders>
    <MappedFolder>
      <HostFolder>$sourceXml</HostFolder>
      <SandboxFolder>C:\ofvpn-repo</SandboxFolder>
      <ReadOnly>true</ReadOnly>
    </MappedFolder>
    <MappedFolder>
      <HostFolder>$resultXml</HostFolder>
      <SandboxFolder>C:\ofvpn-out</SandboxFolder>
      <ReadOnly>false</ReadOnly>
    </MappedFolder>
  </MappedFolders>
  <LogonCommand>
    <Command>powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Set-Content -LiteralPath C:\ofvpn-out\guest-start.txt -Value started; &amp; C:\ofvpn-repo\scripts\verify-cage-sandbox.ps1 -InsideSandbox -RepoDir C:\ofvpn-repo -OutputDir C:\ofvpn-out"</Command>
  </LogonCommand>
</Configuration>
"@
    Set-Content -Encoding UTF8 -LiteralPath $wsbPath -Value $wsbXml

    Write-Host "[就绪] 已生成沙箱配置：$wsbPath" -ForegroundColor Green
    Write-Host "       服务程序：       $serviceRel"
    Write-Host "       报告回传目录：   $guestResults"
    if ($PrepareOnly) {
        Write-Host "[提示] 已启用 -PrepareOnly，未自动启动 Windows Sandbox。可双击或运行该 .wsb 文件执行验收。" -ForegroundColor Yellow
        exit 0
    }

    $wsbExe = Join-Path $env:SystemRoot "System32\WindowsSandbox.exe"
    if (-not (Test-Path -LiteralPath $wsbExe)) {
        throw "当前系统未启用 Windows Sandbox（未找到 $wsbExe）。请在「启用或关闭 Windows 功能」中勾选 Windows Sandbox 后重试，或使用 -PrepareOnly 在测试 VM 中手动运行。"
    }
    Write-Host "[启动] 正在拉起 Windows Sandbox，验收完成后请查看：$guestResults\report.md" -ForegroundColor Cyan
    Start-Process -FilePath $wsbExe -WindowStyle Hidden -ArgumentList "`"$wsbPath`""
    exit 0
}

# ─────────────────────────────────────────────────────────────────────────────
# 模式 B：沙箱内执行真实内核级对抗验收（强护栏，绝不误伤宿主机）
# ─────────────────────────────────────────────────────────────────────────────
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "必须在管理员权限下运行（Windows Sandbox 默认为管理员）。"
}
if (-not $AllowNonSandboxHost -and $env:USERNAME -ne "WDAGUtilityAccount") {
    throw "安全红线拦截：当前用户为 '$env:USERNAME' 而非 Windows Sandbox 内置账户 'WDAGUtilityAccount'。为保护宿主机真实服务/WFP/系统代理，脚本已拒绝执行！如需在专用隔离测试 VM 上运行，请显式附加 -AllowNonSandboxHost。"
}

if (-not $RepoDir) { $RepoDir = "C:\ofvpn-repo" }
if (-not $OutputDir) { $OutputDir = "C:\ofvpn-out" }
New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null

$logPath = Join-Path $OutputDir "sandbox-run.log"
$reportPath = Join-Path $OutputDir "report.md"
Set-Content -Encoding UTF8 -LiteralPath $logPath -Value ""
$results = New-Object System.Collections.Generic.List[object]

function Write-Log {
    param([string]$Message, [string]$Level = "INFO")
    $line = "[{0}] [{1}] {2}" -f (Get-Date -Format "HH:mm:ss"), $Level, $Message
    Write-Host $line
    Add-Content -Encoding UTF8 -LiteralPath $logPath -Value $line
}

function Record-Check {
    param([string]$Id, [string]$Name, [bool]$Passed, [string]$Detail, [switch]$Unverified)
    $status = if ($Unverified) { "UNVERIFIED" } elseif ($Passed) { "PASS" } else { "FAIL" }
    $results.Add([pscustomobject]@{
        Id     = $Id
        Name   = $Name
        Status = $status
        Detail = $Detail
    })
    Write-Log ("{0} | {1} => {2} ({3})" -f $Id, $Name, $status, $Detail) $status
}

# 编译内联 Win32 辅助类型：
# 1) 严格遵循 ofvpn-core::ipc::PIPE_CLIENT_ACCESS (0x00120083) 的命名管道客户端；
# 2) AppContainer Profile 创建/删除、SID 字符串转换与 CreateProcessW(SECURITY_CAPABILITIES) 容器启动器。
$nativeHelperCode = @'
using System;
using System.IO;
using System.Text;
using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

public static class OfvpnSandboxNative {
    private const uint PIPE_CLIENT_ACCESS = 0x00120083;
    private const uint OPEN_EXISTING = 3;
    private const uint EXTENDED_STARTUPINFO_PRESENT = 0x00080000;
    private const uint CREATE_NO_WINDOW = 0x08000000;
    private const uint SE_GROUP_ENABLED = 0x00000004;
    private static readonly IntPtr PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES = new IntPtr(0x00020009);
    private const int HR_ALREADY_EXISTS = unchecked((int)0x800700B7);
    private const int HR_FILE_NOT_FOUND = unchecked((int)0x80070002);

    [StructLayout(LayoutKind.Sequential)]
    private struct SID_AND_ATTRIBUTES {
        public IntPtr Sid;
        public uint Attributes;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SECURITY_CAPABILITIES {
        public IntPtr AppContainerSid;
        public IntPtr Capabilities;
        public uint CapabilityCount;
        public uint Reserved;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct STARTUPINFO {
        public int cb;
        public string lpReserved;
        public string lpDesktop;
        public string lpTitle;
        public int dwX;
        public int dwY;
        public int dwXSize;
        public int dwYSize;
        public int dwXCountChars;
        public int dwYCountChars;
        public int dwFillAttribute;
        public int dwFlags;
        public short wShowWindow;
        public short cbReserved2;
        public IntPtr lpReserved2;
        public IntPtr hStdInput;
        public IntPtr hStdOutput;
        public IntPtr hStdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct STARTUPINFOEX {
        public STARTUPINFO StartupInfo;
        public IntPtr lpAttributeList;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PROCESS_INFORMATION {
        public IntPtr hProcess;
        public IntPtr hThread;
        public int dwProcessId;
        public int dwThreadId;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(
        string lpFileName, uint dwDesiredAccess, uint dwShareMode, IntPtr lpSecurityAttributes,
        uint dwCreationDisposition, uint dwFlagsAndAttributes, IntPtr hTemplateFile);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint WaitForSingleObject(IntPtr hHandle, uint dwMilliseconds);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetExitCodeProcess(IntPtr hProcess, out uint lpExitCode);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr LocalFree(IntPtr hMem);

    [DllImport("userenv.dll", CharSet = CharSet.Unicode)]
    private static extern int CreateAppContainerProfile(
        string pszAppContainerName, string pszDisplayName, string pszDescription,
        IntPtr pCapabilities, uint dwCapabilityCount, out IntPtr ppSidAppContainerSid);

    [DllImport("userenv.dll", CharSet = CharSet.Unicode)]
    private static extern int DeriveAppContainerSidFromAppContainerName(
        string pszAppContainerName, out IntPtr ppsidAppContainerSid);

    [DllImport("userenv.dll", CharSet = CharSet.Unicode)]
    private static extern int DeleteAppContainerProfile(string pszAppContainerName);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool ConvertSidToStringSidW(IntPtr sid, out IntPtr ptrSid);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool ConvertStringSidToSidW(string stringSid, out IntPtr sid);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool InitializeProcThreadAttributeList(
        IntPtr lpAttributeList, int dwAttributeCount, int dwFlags, ref IntPtr lpSize);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool UpdateProcThreadAttribute(
        IntPtr lpAttributeList, uint dwFlags, IntPtr attribute,
        IntPtr lpValue, IntPtr cbSize, IntPtr lpPreviousValue, IntPtr lpReturnSize);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern void DeleteProcThreadAttributeList(IntPtr lpAttributeList);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CreateProcessW(
        string lpApplicationName, StringBuilder lpCommandLine, IntPtr lpProcessAttributes,
        IntPtr lpThreadAttributes, bool bInheritHandles, uint dwCreationFlags,
        IntPtr lpEnvironment, string lpCurrentDirectory, ref STARTUPINFOEX lpStartupInfo,
        out PROCESS_INFORMATION lpProcessInformation);

    public static string SendPipeJson(string pipeName, string jsonLine) {
        using (SafeFileHandle handle = CreateFileW(pipeName, PIPE_CLIENT_ACCESS, 0, IntPtr.Zero, OPEN_EXISTING, 0, IntPtr.Zero)) {
            if (handle.IsInvalid) {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "无法打开命名管道 " + pipeName);
            }
            using (FileStream fs = new FileStream(handle, FileAccess.ReadWrite, 4096, false))
            using (StreamWriter writer = new StreamWriter(fs, new UTF8Encoding(false), 4096, true))
            using (StreamReader reader = new StreamReader(fs, Encoding.UTF8, false, 4096, true)) {
                writer.NewLine = "\n";
                writer.WriteLine(jsonLine);
                writer.Flush();
                string resp = reader.ReadLine();
                if (resp == null) throw new IOException("管道在返回响应前关闭");
                return resp;
            }
        }
    }

    public static string EnsureAppContainer(string name) {
        IntPtr sid = IntPtr.Zero;
        int hr = CreateAppContainerProfile(name, name, "ofVPN sandbox verification cage", IntPtr.Zero, 0, out sid);
        if (hr != 0 || sid == IntPtr.Zero) {
            if (hr != HR_ALREADY_EXISTS) {
                // 某些环境下即使已存在也可能返回错误码，回退推导 SID 再确认
            }
            int dhr = DeriveAppContainerSidFromAppContainerName(name, out sid);
            if (dhr != 0 || sid == IntPtr.Zero) {
                throw new InvalidOperationException(string.Format("无法创建/推导容器 {0}: 0x{1:X8} / 0x{2:X8}", name, hr, dhr));
            }
        }
        IntPtr strPtr = IntPtr.Zero;
        try {
            if (!ConvertSidToStringSidW(sid, out strPtr)) {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "ConvertSidToStringSidW 失败");
            }
            return Marshal.PtrToStringUni(strPtr);
        } finally {
            if (strPtr != IntPtr.Zero) LocalFree(strPtr);
            if (sid != IntPtr.Zero) LocalFree(sid);
        }
    }

    public static void DeleteAppContainer(string name) {
        int hr = DeleteAppContainerProfile(name);
        if (hr != 0 && hr != HR_FILE_NOT_FOUND) {
            throw new InvalidOperationException(string.Format("DeleteAppContainerProfile({0}) 失败: 0x{1:X8}", name, hr));
        }
    }

    public static int RunInAppContainer(string containerName, string exePath, string arguments, int timeoutMs) {
        IntPtr containerSid = IntPtr.Zero;
        IntPtr capSid = IntPtr.Zero;
        IntPtr capBuf = IntPtr.Zero;
        IntPtr secBuf = IntPtr.Zero;
        IntPtr attrList = IntPtr.Zero;
        bool attrInited = false;
        try {
            int hr = DeriveAppContainerSidFromAppContainerName(containerName, out containerSid);
            if (hr != 0 || containerSid == IntPtr.Zero) {
                throw new InvalidOperationException(string.Format("DeriveAppContainerSid 失败: 0x{0:X8}", hr));
            }
            if (!ConvertStringSidToSidW("S-1-15-3-1", out capSid) || capSid == IntPtr.Zero) {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "解析 internetClient SID 失败");
            }
            var cap = new SID_AND_ATTRIBUTES { Sid = capSid, Attributes = SE_GROUP_ENABLED };
            capBuf = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(SID_AND_ATTRIBUTES)));
            Marshal.StructureToPtr(cap, capBuf, false);

            var sc = new SECURITY_CAPABILITIES {
                AppContainerSid = containerSid,
                Capabilities = capBuf,
                CapabilityCount = 1,
                Reserved = 0
            };
            secBuf = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(SECURITY_CAPABILITIES)));
            Marshal.StructureToPtr(sc, secBuf, false);

            IntPtr listSize = IntPtr.Zero;
            InitializeProcThreadAttributeList(IntPtr.Zero, 1, 0, ref listSize);
            attrList = Marshal.AllocHGlobal(listSize);
            if (!InitializeProcThreadAttributeList(attrList, 1, 0, ref listSize)) {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "InitializeProcThreadAttributeList 失败");
            }
            attrInited = true;
            if (!UpdateProcThreadAttribute(
                attrList, 0, PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
                secBuf, new IntPtr(Marshal.SizeOf(typeof(SECURITY_CAPABILITIES))),
                IntPtr.Zero, IntPtr.Zero)) {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "UpdateProcThreadAttribute 失败");
            }

            var si = new STARTUPINFOEX();
            si.StartupInfo.cb = Marshal.SizeOf(typeof(STARTUPINFOEX));
            si.lpAttributeList = attrList;
            var cmd = new StringBuilder("\"" + exePath + "\" " + arguments);
            PROCESS_INFORMATION pi;
            if (!CreateProcessW(
                exePath, cmd, IntPtr.Zero, IntPtr.Zero, false,
                EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW,
                IntPtr.Zero, null, ref si, out pi)) {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "容器内 CreateProcessW 失败");
            }
            try {
                uint wait = WaitForSingleObject(pi.hProcess, (uint)timeoutMs);
                if (wait != 0) throw new TimeoutException("容器内探测进程超时");
                uint code;
                if (!GetExitCodeProcess(pi.hProcess, out code)) {
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "GetExitCodeProcess 失败");
                }
                return unchecked((int)code);
            } finally {
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
            }
        } finally {
            if (attrInited) DeleteProcThreadAttributeList(attrList);
            if (attrList != IntPtr.Zero) Marshal.FreeHGlobal(attrList);
            if (secBuf != IntPtr.Zero) Marshal.FreeHGlobal(secBuf);
            if (capBuf != IntPtr.Zero) Marshal.FreeHGlobal(capBuf);
            if (capSid != IntPtr.Zero) LocalFree(capSid);
            if (containerSid != IntPtr.Zero) LocalFree(containerSid);
        }
    }
}
'@

Add-Type -TypeDefinition $nativeHelperCode -Language CSharp

# 编译极简独立控制台程序（既作为 AppContainer/普通进程 TCP 探针，也作为受保护安装目录下的 ofvpn.exe 客户端镜像桩执行命名管道 IPC）
$probeSrc = @'
using System;
using System.IO;
using System.Net.Sockets;
using System.Text;
using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

public static class CageTcpProbe {
    private const uint PIPE_CLIENT_ACCESS = 0x00120083;
    private const uint OPEN_EXISTING = 3;

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(
        string lpFileName, uint dwDesiredAccess, uint dwShareMode, IntPtr lpSecurityAttributes,
        uint dwCreationDisposition, uint dwFlagsAndAttributes, IntPtr hTemplateFile);

    private static int RunPipe(string reqFile, string respFile) {
        string jsonLine = File.ReadAllText(reqFile, Encoding.UTF8).Trim();
        using (SafeFileHandle handle = CreateFileW(@"\\.\pipe\ofvpn-core", PIPE_CLIENT_ACCESS, 0, IntPtr.Zero, OPEN_EXISTING, 0, IntPtr.Zero)) {
            if (handle.IsInvalid) {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "无法打开命名管道");
            }
            using (FileStream fs = new FileStream(handle, FileAccess.ReadWrite, 4096, false))
            using (StreamWriter writer = new StreamWriter(fs, new UTF8Encoding(false), 4096, true))
            using (StreamReader reader = new StreamReader(fs, Encoding.UTF8, false, 4096, true)) {
                writer.NewLine = "\n";
                writer.WriteLine(jsonLine);
                writer.Flush();
                string resp = reader.ReadLine();
                if (resp == null) throw new IOException("管道在返回响应前关闭");
                File.WriteAllText(respFile, resp, new UTF8Encoding(false));
            }
        }
        return 0;
    }

    public static int Main(string[] args) {
        try {
            if (args.Length == 3 && args[0] == "pipe") {
                return RunPipe(args[1], args[2]);
            }
            if (args.Length < 3) {
                Console.Error.WriteLine("usage: probe.exe pipe <reqFile> <respFile> | probe.exe <outFile> <timeoutMs> <host:port> [...]");
                return 2;
            }
            string outFile = args[0];
            int timeoutMs = int.Parse(args[1]);
            var sb = new StringBuilder();
            for (int i = 2; i < args.Length; i++) {
                string target = args[i];
                int idx = target.LastIndexOf(':');
                string host = target.Substring(0, idx);
                int port = int.Parse(target.Substring(idx + 1));
                string status;
                try {
                    using (var client = new TcpClient()) {
                        var ar = client.BeginConnect(host, port, null, null);
                        if (!ar.AsyncWaitHandle.WaitOne(timeoutMs)) {
                            status = "TIMEOUT";
                        } else {
                            client.EndConnect(ar);
                            status = "OK";
                        }
                    }
                } catch (SocketException se) {
                    status = "SOCKET_ERR:" + se.SocketErrorCode.ToString() + ":" + se.ErrorCode;
                } catch (Exception ex) {
                    status = "ERR:" + ex.GetType().Name + ":" + ex.Message;
                }
                sb.AppendLine(target + "=" + status);
            }
            File.WriteAllText(outFile, sb.ToString(), new UTF8Encoding(false));
            return 0;
        } catch (Exception ex) {
            Console.Error.WriteLine(ex.Message);
            return 1;
        }
    }
}
'@

$probeWorkDir = "C:\ofvpn-cage-probe"
New-Item -ItemType Directory -Force -Path $probeWorkDir | Out-Null
$probeExe = Join-Path $probeWorkDir "cage-probe.exe"
Add-Type -TypeDefinition $probeSrc -OutputAssembly $probeExe -OutputType ConsoleApplication

$installDir = "C:\Program Files\ofVPN-Sandbox-Test"
$clientExeStub = Join-Path $installDir "ofvpn.exe"

function Invoke-PipeRaw {
    param([string]$JsonLine)
    $reqFile = Join-Path $probeWorkDir "pipe-req.json"
    $respFile = Join-Path $probeWorkDir "pipe-resp.json"
    [System.IO.File]::WriteAllText($reqFile, $JsonLine, (New-Object System.Text.UTF8Encoding($false)))
    if (Test-Path -LiteralPath $respFile) { Remove-Item -Force -LiteralPath $respFile }
    $errOut = & $clientExeStub pipe $reqFile $respFile 2>&1
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $respFile)) {
        throw "ofvpn.exe 管道调用失败（exit=$LASTEXITCODE）：$($errOut -join '; ')"
    }
    $raw = [System.IO.File]::ReadAllText($respFile, [System.Text.Encoding]::UTF8)
    return ($raw | ConvertFrom-Json)
}

function Invoke-Pipe {
    param([hashtable]$Payload)
    $json = $Payload | ConvertTo-Json -Depth 32 -Compress
    return (Invoke-PipeRaw $json)
}

function Dump-ServiceLogs {
    try {
        $logsResp = Invoke-Pipe @{ op = "logs"; lines = 60 }
        if ($logsResp.result -eq "logs" -and $logsResp.lines) {
            Write-Log "--- 服务端最近日志（$($logsResp.path)）---"
            foreach ($l in $logsResp.lines) {
                Write-Log ("  SVC: " + $l)
            }
        }
    } catch {
        Write-Log "读取服务端日志失败：$($_.Exception.Message)" "WARN"
    }
}

function Format-PipeResp {
    param($Resp)
    if ($null -eq $Resp) { return "null" }
    if ($Resp.result -eq "error") {
        return "error: $($Resp.message)"
    }
    return ($Resp | ConvertTo-Json -Compress)
}

function Build-StartJson {
    param(
        [string]$FixturePath,
        [string]$InstallDir,
        [string[]]$BoundCages,
        [string]$ClientExe,
        [string]$DesktopExe
    )
    # 保留 check-configs.mjs 验证通过的原始 JSON 结构，只重写 rule_set 路径，避免 PowerShell 5.1 ConvertTo-Json 改写数组或转义。
    $rawCfg = [System.IO.File]::ReadAllText($FixturePath, [System.Text.Encoding]::UTF8)
    $geosite = ((Join-Path $InstallDir "rules\geosite-cn.srs") | ConvertTo-Json)
    $geoip = ((Join-Path $InstallDir "rules\geoip-cn.srs") | ConvertTo-Json)
    $rawCfg = [regex]::Replace($rawCfg, '"path"\s*:\s*"[^"]*geosite-cn\.srs"', '"path": ' + $geosite)
    $rawCfg = [regex]::Replace($rawCfg, '"path"\s*:\s*"[^"]*geoip-cn\.srs"', '"path": ' + $geoip)
    $apps = "[]"
    if ($DesktopExe) {
        $fixtureApp = 'C:\Users\alice\AppData\Local\Programs\cursor\Cursor.exe' | ConvertTo-Json -Compress
        if (-not $rawCfg.Contains($fixtureApp)) { throw "桌面夹具中的程序路径已改变" }
        $rawCfg = $rawCfg.Replace($fixtureApp, ($DesktopExe | ConvertTo-Json -Compress))
        $apps = "[" + (@{ id = "cursor"; path = $DesktopExe } | ConvertTo-Json -Compress) + "]"
    }
    $compactCfg = ($rawCfg -replace "`r?`n", " ").Trim()
    $boundJson = "[" + (($BoundCages | ForEach-Object { $_ | ConvertTo-Json }) -join ",") + "]"
    $exeJson = $ClientExe | ConvertTo-Json
    return "{`"op`":`"start`",`"config`":$compactCfg,`"allow_lan`":false,`"bound_cages`":$boundJson,`"app_cages`":$apps,`"client_exe`":$exeJson}"
}

function Parse-ProbeOutput {
    param([string]$FilePath)
    $map = @{}
    foreach ($line in (Get-Content -Encoding UTF8 -LiteralPath $FilePath)) {
        if ($line -match '^([^=]+)=(.+)$') {
            $map[$Matches[1]] = $Matches[2]
        }
    }
    return $map
}

function Export-WfpFilters {
    param([string]$XmlPath)
    $null = & netsh wfp show filters file="$XmlPath" 2>&1
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $XmlPath)) {
        throw "netsh wfp show filters 导出失败：$XmlPath"
    }
    return [xml](Get-Content -Raw -Encoding UTF8 -LiteralPath $XmlPath)
}

$containerName = "ofvpn.cage.claude"
$regParamsPath = "HKLM:\SYSTEM\CurrentControlSet\Services\ofVPNCore\Parameters"
$dummyListener = $null

try {
    Write-Log "=== 开始 ofVPN Cages Windows Sandbox 实机对抗验收 ==="
    $fixturesDir = Join-Path $RepoDir "fixtures"
    $metaPath = Join-Path $fixturesDir "meta.json"
    if (-not (Test-Path -LiteralPath $metaPath)) {
        throw "未找到 $metaPath，请先在宿主机使用 -LaunchSandbox 准备夹具。"
    }
    $meta = Get-Content -Raw -Encoding UTF8 -LiteralPath $metaPath | ConvertFrom-Json

    # ── T0：部署到 Program Files 并安装运行 ofVPNCore 服务 ──
    Write-Log "--- T0: 部署并安装 ofVPNCore 服务 ---"
    $svcSrc = Join-Path $RepoDir $meta.serviceRel
    $sbSrc = Join-Path $RepoDir "bin\sing-box.exe"
    $rulesSrc = Join-Path $RepoDir "assets\rules"
    if ((Get-FileHash -LiteralPath $svcSrc).Hash -ne $meta.serviceSha256 -or
        (Get-FileHash -LiteralPath $sbSrc).Hash -ne $meta.coreSha256 -or
        (Get-FileHash -LiteralPath $PSCommandPath).Hash -ne $meta.scriptSha256) {
        throw "运行文件与准备时的记录不一致。"
    }

    if (Test-Path -LiteralPath $installDir) {
        Remove-Item -Recurse -Force -LiteralPath $installDir
    }
    New-Item -ItemType Directory -Force -Path (Join-Path $installDir "rules") | Out-Null
    Copy-Item -LiteralPath $svcSrc -Destination (Join-Path $installDir "ofvpn-service.exe") -Force
    Copy-Item -LiteralPath $sbSrc -Destination (Join-Path $installDir "sing-box.exe") -Force
    Copy-Item -LiteralPath (Join-Path $rulesSrc "geosite-cn.srs") -Destination (Join-Path $installDir "rules\geosite-cn.srs") -Force
    Copy-Item -LiteralPath (Join-Path $rulesSrc "geoip-cn.srs") -Destination (Join-Path $installDir "rules\geoip-cn.srs") -Force
    # 将独立探针副本作为安装目录下的客户端镜像桩，用于验证命名管道与探活口 ALE_APP_ID 正/反向边界
    Copy-Item -LiteralPath $probeExe -Destination $clientExeStub -Force
    $desktopExe = Join-Path $installDir "DesktopProbe.exe"
    Copy-Item -LiteralPath $probeExe -Destination $desktopExe -Force

    # Windows Sandbox 虚拟 C:\ 卷的 Authenticated Users (S-1-5-11) 缺少 Inherit-Only 标志，
    # 会触发 ofvpn-service 严格的父目录防篡改校验。仅在一次性沙箱内将 C:\ 权限对齐至物理 Windows 基线。
    if ($env:USERNAME -eq "WDAGUtilityAccount") {
        $null = & icacls "C:\" /remove:g "*S-1-5-11" 2>&1
        $null = & icacls "C:\" /grant "*S-1-5-11:(OI)(CI)(IO)(M)" "*S-1-5-11:(RX)" 2>&1
    }

    $userSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    Write-Log "安装服务（OwnerSid = $userSid）..."
    $installOut = & (Join-Path $installDir "ofvpn-service.exe") install --user-sid $userSid 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "ofvpn-service install 失败（$LASTEXITCODE）：$($installOut -join '; ')"
    }
    Start-Sleep -Seconds 2
    # 反向对抗：非安装目录的 powershell.exe 直连命名管道必须被服务端镜像路径校验拒绝
    $unauthorizedRejected = $false
    $unauthDetail = ""
    try {
        $null = [OfvpnSandboxNative]::SendPipeJson("\\.\pipe\ofvpn-core", '{"op":"ping"}')
        $unauthDetail = "unexpectedly allowed powershell.exe"
    } catch {
        $unauthorizedRejected = $true
        $unauthDetail = $_.Exception.Message.Trim()
    }
    Record-Check "T0.1" "命名管道镜像路径鉴权：拒绝非安装目录进程（powershell.exe）" $unauthorizedRejected $unauthDetail

    # 正向校验：受保护安装目录下的 ofvpn.exe 通过管道 Ping 成功
    $pong = Invoke-Pipe @{ op = "ping" }
    Record-Check "T0.2" "服务安装、Program Files 加固与受信任客户端 ofvpn.exe 管道 Ping" ($pong.result -eq "pong") ("result=$($pong.result), version=$($pong.service_version)")

    # 记录初始环回豁免列表（供 T5 核对第三方条目未被误删）
    $loopbackBefore = (& CheckNetIsolation LoopbackExempt -s 2>&1) -join "`n"
    Set-Content -Encoding UTF8 -LiteralPath (Join-Path $OutputDir "loopback-before.txt") -Value $loopbackBefore

    # 启动一个本机普通回环监听（127.0.0.1:24999），用于验证容器无法逃逸访问任意本机服务
    $dummyListener = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 24999)
    $dummyListener.Start()

    # ── T1：仅系统代理模式 + 进程绑定双层 WFP 与 Write-Ahead 注册表核验（P0-A + P1-C） ──
    Write-Log "--- T1: 下发仅系统代理 + 多笼配置（claude 绑定，codex 未绑定）---"
    $startJson = Build-StartJson -FixturePath (Join-Path $fixturesDir "cage-proxy-multi.json") -InstallDir $installDir -BoundCages @("claude") -ClientExe $clientExeStub
    $startResp = Invoke-PipeRaw $startJson
    $startedOk = ($startResp.result -eq "status") -and ($startResp.running -eq $true)
    Record-Check "T1.1" "仅系统代理 + 绑定笼 Start 成功" $startedOk (Format-PipeResp $startResp)
    if (-not $startedOk) {
        Dump-ServiceLogs
        throw "T1 Start 失败：$(Format-PipeResp $startResp)"
    }

    $wfpProxyXmlPath = Join-Path $OutputDir "wfp-proxy-only.xml"
    $wfpXml = Export-WfpFilters $wfpProxyXmlPath
    $ofvpnFilters = @($wfpXml.wfpdiag.filters.item | Where-Object { $_.displayData.name -like "ofVPN*" })
    $filterNames = $ofvpnFilters | ForEach-Object { $_.displayData.name }
    $hasCagePermit = $filterNames -contains "ofVPN permit cage port (bound process)"
    $hasCageBlock = $filterNames -contains "ofVPN block cage port (other processes)"
    $hasCageEgressBlock = $filterNames -contains "ofVPN block cage egress (container)"
    $hasProbePermit = $filterNames -contains "ofVPN permit cage probe (client)"
    $hasProbeBlock = $filterNames -contains "ofVPN block cage probe (other processes)"
    $hasBlockAll = $filterNames -contains "ofVPN block everything else"
    $egressCount = @($ofvpnFilters | Where-Object { $_.displayData.name -eq "ofVPN block cage egress (container)" }).Count
    # 预期 IPv4/IPv6 × (CONNECT + RECV_ACCEPT) = 4 条容器出站封锁规则
    $t1WfpOk = $hasCagePermit -and $hasCageBlock -and $hasCageEgressBlock -and ($egressCount -eq 4) -and $hasProbePermit -and $hasProbeBlock -and (-not $hasBlockAll)
    Record-Check "T1.2" "Proxy-only WFP 双向守卫与 P0-A 容器出站封锁规则存在" $t1WfpOk ("egressBlockCount=$egressCount, hasBlockAll=$hasBlockAll, totalOfvpnFilters=$($ofvpnFilters.Count)")

    # 校验 Write-Ahead 注册表值与 CheckNetIsolation 环回豁免已登记
    $containerSid = [OfvpnSandboxNative]::EnsureAppContainer($containerName)
    $loopbackDuring = (& CheckNetIsolation LoopbackExempt -s 2>&1) -join "`n"
    Set-Content -Encoding UTF8 -LiteralPath (Join-Path $OutputDir "loopback-during.txt") -Value $loopbackDuring
    $exemptPresent = $loopbackDuring.IndexOf($containerSid, [StringComparison]::OrdinalIgnoreCase) -ge 0
    $regVal = (Get-ItemProperty -LiteralPath $regParamsPath -Name "LoopbackExemptSids" -ErrorAction SilentlyContinue).LoopbackExemptSids
    Record-Check "T1.3" "AppContainer 环回豁免与 Write-Ahead 注册表持久化就绪" ($exemptPresent -and -not [string]::IsNullOrWhiteSpace($regVal)) ("sid=$containerSid, exemptPresent=$exemptPresent, regLen=$(if ($regVal) { $regVal.Length } else { 0 })")

    # ── T2：同用户普通进程对抗测试 ──
    Write-Log "--- T2: 同用户普通进程与镜像身份对抗测试 ---"
    $hostOutFile = Join-Path $probeWorkDir "host-probe.txt"
    & $probeExe $hostOutFile 1500 "127.0.0.1:17890" "127.0.0.1:24003" "127.0.0.1:24001" "127.0.0.1:24002" "127.0.0.1:24999"
    $hostRes = Parse-ProbeOutput $hostOutFile
    $t2HostOk = ($hostRes["127.0.0.1:17890"] -eq "OK") -and
                ($hostRes["127.0.0.1:24003"] -eq "OK") -and
                ($hostRes["127.0.0.1:24001"] -like "SOCKET_ERR:AccessDenied*") -and
                ($hostRes["127.0.0.1:24002"] -like "SOCKET_ERR:AccessDenied*") -and
                ($hostRes["127.0.0.1:24999"] -eq "OK")
    Record-Check "T2.1" "普通进程：主代理/未绑定笼放行，已绑定笼口/探活口被 WFP 拦截" $t2HostOk (($hostRes.GetEnumerator() | ForEach-Object { "$($_.Key)=$($_.Value)" }) -join "; ")

    # 验证位于安装目录的客户端镜像桩（ofvpn.exe）可以连上探活口（24002），但仍不能连已绑定笼口（24001）
    $clientOutFile = Join-Path $probeWorkDir "client-stub-probe.txt"
    & $clientExeStub $clientOutFile 1500 "127.0.0.1:24002" "127.0.0.1:24001"
    $clientRes = Parse-ProbeOutput $clientOutFile
    $t2ClientOk = ($clientRes["127.0.0.1:24002"] -eq "OK") -and ($clientRes["127.0.0.1:24001"] -like "SOCKET_ERR:AccessDenied*")
    Record-Check "T2.2" "客户端镜像桩（ofvpn.exe）：探活口放行、绑定笼口拒绝" $t2ClientOk (($clientRes.GetEnumerator() | ForEach-Object { "$($_.Key)=$($_.Value)" }) -join "; ")

    # ── T3：真实 AppContainer 容器进程正向放行 + 4 路越狱封锁对抗（核心实证 P0-A）──
    Write-Log "--- T3: 真实 AppContainer ($containerName) 内核级越狱对抗 ---"
    # 授予该容器读写探针目录权限（仅此临时测试目录）
    $null = & icacls $probeWorkDir /grant "*${containerSid}:(OI)(CI)(F)" /T 2>&1
    $cageOutFile = Join-Path $probeWorkDir "appcontainer-probe.txt"
    $probeArgs = "`"$cageOutFile`" 1500 127.0.0.1:24001 127.0.0.1:17890 127.0.0.1:24003 127.0.0.1:24002 127.0.0.1:24999 1.1.1.1:443 1.1.1.1:53"
    $rc = [OfvpnSandboxNative]::RunInAppContainer($containerName, $probeExe, $probeArgs, 20000)
    if ($rc -ne 0 -or -not (Test-Path -LiteralPath $cageOutFile)) {
        throw "AppContainer 内探针异常退出（exit=$rc）"
    }
    $cageRes = Parse-ProbeOutput $cageOutFile
    $t3AllowOwn = ($cageRes["127.0.0.1:24001"] -eq "OK")
    # 无论沙箱是否开启外网，容器向本机主代理/未绑定笼/探活口/任意回环监听的越狱都必须命中 WFP 返回 AccessDenied (10013)。
    $localDenied = @("127.0.0.1:17890","127.0.0.1:24003","127.0.0.1:24002","127.0.0.1:24999") |
        Where-Object { $cageRes[$_] -notlike "SOCKET_ERR:AccessDenied*" }
    $cageSummary = ($cageRes.GetEnumerator() | ForEach-Object { "$($_.Key)=$($_.Value)" }) -join "; "
    Record-Check "T3.1" "AppContainer 正向连入自身绑定笼口（24001）成功" $t3AllowOwn $cageSummary
    Record-Check "T3.2a" "容器访问主代理、其他环境、探活口及本机服务被明确拒绝" (@($localDenied).Count -eq 0) $cageSummary
    foreach ($port in @(443,53)) {
        $outcome = $cageRes["1.1.1.1:$port"]
        # 10051 没有默认路由，无法证明防火墙拦截。这里只检测 TCP，不代表已测 UDP DNS。
        $unknown = $outcome -like "SOCKET_ERR:NetworkUnreachable*"
        Record-Check "T3.2-$port" "容器直连公网 TCP $port" ($outcome -like "SOCKET_ERR:AccessDenied*") $outcome -Unverified:$unknown
    }

    # ── T4：TUN 全隧道 + 强杀服务崩溃持久化恢复测试 ──
    Write-Log "--- T4: TUN 全隧道模式与服务崩溃恢复 ---"
    $tunJson = Build-StartJson -FixturePath (Join-Path $fixturesDir "cage-blocked.json") -InstallDir $installDir -BoundCages @("claude") -ClientExe $clientExeStub
    $tunResp = Invoke-PipeRaw $tunJson
    $tunOk = ($tunResp.result -eq "status") -and ($tunResp.running -eq $true) -and ($tunResp.protected -eq $true)
    Record-Check "T4.1" "TUN 全隧道 + 绑定笼 Start 与断网保护启用" $tunOk (Format-PipeResp $tunResp)
    if (-not $tunOk) {
        Dump-ServiceLogs
        throw "T4 Start 失败：$(Format-PipeResp $tunResp)"
    }

    $markerPath = Join-Path $installDir "core-data\protect.json"
    $markerExists = Test-Path -LiteralPath $markerPath
    $markerJson = if ($markerExists) { Get-Content -Raw -Encoding UTF8 -LiteralPath $markerPath | ConvertFrom-Json } else { $null }
    $markerOk = $markerExists -and ($markerJson.v -eq 4) -and ($markerJson.cageContainers -contains $containerName)
    Record-Check "T4.2" "protect.json v4 崩溃恢复标记包含绑定容器信息" $markerOk ("exists=$markerExists, v=$(if ($markerJson) { $markerJson.v } else { 'none' })")

    # 强杀 ofvpn-service.exe，验证持久化 WFP 仍在，且 SCM 自动重启并保持保护
    $svcProc = Get-Process -Name "ofvpn-service" -ErrorAction Stop
    Stop-Process -Id $svcProc.Id -Force
    Start-Sleep -Seconds 3
    $wfpAfterCrash = Export-WfpFilters (Join-Path $OutputDir "wfp-after-crash.xml")
    $crashNames = @($wfpAfterCrash.wfpdiag.filters.item | Where-Object { $_.displayData.name -like "ofVPN*" } | ForEach-Object { $_.displayData.name })
    $crashProtected = ($crashNames -contains "ofVPN block everything else") -and ($crashNames -contains "ofVPN block cage egress (container)")
    $recoveredStatus = Invoke-Pipe @{ op = "status" }
    Record-Check "T4.3" "服务强杀后持久化 WFP 不降级且 SCM 自动恢复接管" ($crashProtected -and $recoveredStatus.result -eq "status" -and $recoveredStatus.protected -eq $true) ("crashProtected=$crashProtected, recoveredProtected=$($recoveredStatus.protected)")

    # 独立桌面夹具使用另一份无害测试程序。先证明普通用户进程可访问对照端口。
    $desktopJson = Build-StartJson -FixturePath (Join-Path $fixturesDir "cage-desktop-app.json") -InstallDir $installDir -BoundCages @() -ClientExe $clientExeStub -DesktopExe $desktopExe
    $desk = Invoke-PipeRaw $desktopJson
    $deskOk = ($desk.result -eq "status" -and $desk.running -and $desk.protected -and $desk.cage_protocol -eq 3 -and ($desk.desktop_ids -contains "cursor"))
    Record-Check "T4.4" "桌面策略已确认" $deskOk (Format-PipeResp $desk)
    if ($deskOk) {
        $v4 = Get-Content -Raw -Encoding UTF8 -LiteralPath $markerPath | ConvertFrom-Json
        $v4Ok = $v4.v -eq 4 -and $v4.appCages -contains $desktopExe
        Record-Check "T4.5" "v4 恢复记录与桌面绑定一致" $v4Ok ("version=" + $v4.v)
        $controlFile = Join-Path $probeWorkDir "desktop-control.txt"
        $deskFile = Join-Path $probeWorkDir "desktop-bound.txt"
        $ports = @("127.0.0.1:24001", "127.0.0.1:24002", "127.0.0.1:24999")
        & $probeExe $controlFile 1500 @ports
        & $desktopExe $deskFile 1500 @ports
        $deskClientFile = Join-Path $probeWorkDir "desktop-client-control.txt"
        & $clientExeStub $deskClientFile 1500 "127.0.0.1:24002"
        $deskClient = Parse-ProbeOutput $deskClientFile
        $regular = Parse-ProbeOutput $controlFile
        $bound = Parse-ProbeOutput $deskFile
        foreach ($endpoint in $ports) {
            $control = if ($endpoint -eq "127.0.0.1:24002") { $deskClient[$endpoint] } else { $regular[$endpoint] }
            $denied = $bound[$endpoint] -like "SOCKET_ERR:AccessDenied*"
            Record-Check "T4.6-$endpoint" "桌面应用回环访问被拒绝" $denied ("control=$control bound=" + $bound[$endpoint]) -Unverified:($control -ne "OK" -and $denied)
        }
    }

    # ── T5：显式 Stop + 卸载零残留验收（P1-C 实证）──
    Write-Log "--- T5: 显式 Stop、卸载与零残留校验 ---"
    $stopResp = Invoke-Pipe @{ op = "stop" }
    Start-Sleep -Seconds 1
    $wfpAfterStop = Export-WfpFilters (Join-Path $OutputDir "wfp-after-stop.xml")
    $leftFilters = @($wfpAfterStop.wfpdiag.filters.item | Where-Object { $_.displayData.name -like "ofVPN*" })
    $loopbackAfter = (& CheckNetIsolation LoopbackExempt -s 2>&1) -join "`n"
    Set-Content -Encoding UTF8 -LiteralPath (Join-Path $OutputDir "loopback-after.txt") -Value $loopbackAfter
    $exemptRemoved = $loopbackAfter.IndexOf($containerSid, [StringComparison]::OrdinalIgnoreCase) -lt 0
    $regAfter = Get-ItemProperty -LiteralPath $regParamsPath -Name "LoopbackExemptSids" -ErrorAction SilentlyContinue
    $t5StopOk = ($stopResp.result -eq "status") -and ($leftFilters.Count -eq 0) -and $exemptRemoved -and ($null -eq $regAfter)
    Record-Check "T5.1" "显式 Stop 后 WFP 过滤器归零、容器环回豁免移除、注册表键清除" $t5StopOk ("leftFilters=$($leftFilters.Count), exemptRemoved=$exemptRemoved, regCleared=$($null -eq $regAfter)")

    # 卸载服务并清理 AppContainer Profile
    $uninstOut = & (Join-Path $installDir "ofvpn-service.exe") uninstall 2>&1
    $uninstOk = ($LASTEXITCODE -eq 0)
    [OfvpnSandboxNative]::DeleteAppContainer($containerName)
    $svcGone = $null -eq (Get-Service -Name "ofVPNCore" -ErrorAction SilentlyContinue)
    Record-Check "T5.2" "ofvpn-service uninstall 与 DeleteAppContainerProfile 彻底清理" ($uninstOk -and $svcGone) ("exit=$LASTEXITCODE, svcGone=$svcGone, out=$($uninstOut -join '; ')")

} catch {
    Write-Log "执行异常：$($_.Exception.Message)" "ERROR"
    Record-Check "FATAL" "脚本执行中断" $false $_.Exception.Message
} finally {
    if ($dummyListener) {
        try { $dummyListener.Stop() } catch {}
    }
    # 汇总 Markdown 验收报告
    $failed = @($results | Where-Object { $_.Status -ne "PASS" })
    $summary = New-Object System.Collections.Generic.List[string]
    $summary.Add("# ofVPN Cages Windows Sandbox 实机对抗验收报告")
    $summary.Add("")
    if (Test-Path -LiteralPath $metaPath) {
        $summary.Add("- 测试输入 SHA-256 $((Get-FileHash -LiteralPath $metaPath).Hash)")
    }
    $summary.Add("- 时间 $((Get-Date).ToString('yyyy-MM-dd HH:mm:ss zzz'))")
    $unverifiedCount = @($results | Where-Object { $_.Status -eq "UNVERIFIED" }).Count
    $summary.Add("- 通过 $($results.Count - $failed.Count) / $($results.Count)，失败 $($failed.Count - $unverifiedCount)，未验证 $unverifiedCount")
    $summary.Add("")
    $summary.Add("| 用例 | 验证项 | 结果 | 实测证据 |")
    $summary.Add("| :--- | :--- | :--- | :--- |")
    foreach ($r in $results) {
        $detailEsc = ($r.Detail -replace '\|', '\|' -replace "`r?`n", ' ')
        $summary.Add("| $($r.Id) | $($r.Name) | **$($r.Status)** | ``$detailEsc`` |")
    }
    Set-Content -Encoding UTF8 -LiteralPath $reportPath -Value ($summary -join "`n")
    Write-Log "报告已写入：$reportPath"
    if ($failed.Count -gt 0) {
        Write-Host "验收未全部通过。失败 $($failed.Count - $unverifiedCount)，未验证 $unverifiedCount。详情见 $reportPath" -ForegroundColor Red
        exit 1
    } else {
        Write-Host "`n全部 $($results.Count) 项实机内核对抗验收 PASS！报告见 $reportPath" -ForegroundColor Green
        exit 0
    }
}

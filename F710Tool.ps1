# ============================================================
#  Logitech F710 配对工具  (F710Tool)
#
#  用法：
#    F710Tool.cmd              配一套：准备文件 + 启动 + 自动点继续 + 监测结果
#    F710Tool.cmd -Verify      配完后验证手柄输入
#    F710Tool.cmd -Diagnose    只诊断接收器状态，不做任何操作
#    F710Tool.cmd -NoAuto      不自动点“继续”，由你手动点
#
#  说明：首次运行会从 Logitech 官方 CDN 下载 F710ConnectUtility，
#        校验 SHA256 后从它的资源段提取 DJAPI.dll。
# ============================================================
param(
    [switch]$Diagnose,
    [switch]$Verify,
    [switch]$NoAuto
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$exe  = Join-Path $root "F710ConnectUtility_2.15.264.exe"
$dll  = Join-Path $root "DJAPI.dll"
$log  = Join-Path $root "F710Tool.log"
$tempDll = Join-Path $env:TEMP "DJAPI.dll"

# 官方文件校验值（来自 Logitech 官方 CDN，2016-01-13 构建）
$exeUrl = "https://download01.logi.com/web/ftp/pub/techsupport/joystick/F710ConnectUtility_2.15.264.exe"
$exeSha = "E8B3400ACAD4C3563D8CE6ABB564A3D29F24E04CD9B44962819392B07B31E67A"
$dllSha = "185D70216AC1053E39A2AEA11FE7BCBFBF5E241401C2C659764B3B3C7FE20202"

function Say {
    param([string]$msg = "", [string]$color = "Gray")
    Write-Host $msg -ForegroundColor $color
    try {
        ("{0}  {1}" -f (Get-Date -Format "yyyy-MM-dd HH:mm:ss"), $msg) |
            Out-File -FilePath $log -Append -Encoding utf8
    } catch {}
}

# ---------- 下载官方程序 ----------
function Get-OfficialExe {
    if (Test-Path $exe) {
        if ((Get-FileHash $exe -Algorithm SHA256).Hash -eq $exeSha) { return $true }
        Say "      现有官方程序哈希不符，重新下载" Yellow
        Remove-Item $exe -Force -ErrorAction SilentlyContinue
    }
    Say "      未找到官方程序，正在从 Logitech 官方下载 ..." DarkGray
    $tmp = Join-Path $env:TEMP ("F710ConnectUtility_" + [guid]::NewGuid().ToString("N") + ".exe")
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        Invoke-WebRequest -Uri $exeUrl -OutFile $tmp -UseBasicParsing -TimeoutSec 180
    } catch {
        Say ("      [错误] 下载失败：" + $_.Exception.Message) Red
        Say ("      请手动下载后放到：" + $exe) Yellow
        Say ("      下载地址：" + $exeUrl) Yellow
        return $false
    }
    $h = (Get-FileHash $tmp -Algorithm SHA256).Hash
    if ($h -ne $exeSha) {
        Say ("      [错误] 下载文件哈希不符，已丢弃（期望 " + $exeSha.Substring(0, 12) + "...）") Red
        Remove-Item $tmp -Force -ErrorAction SilentlyContinue
        return $false
    }
    Move-Item $tmp $exe -Force
    Say "      已下载并通过 SHA256 校验" Green
    return $true
}

# ---------- 从官方 exe 的资源段提取 DJAPI.dll ----------
function Expand-Djapi {
    if (Test-Path $dll) {
        if ((Get-FileHash $dll -Algorithm SHA256).Hash -eq $dllSha) { return $true }
        Say "      现有 DJAPI.dll 哈希不符，重新提取" Yellow
        Remove-Item $dll -Force -ErrorAction SilentlyContinue
    }
    Say "      正在从官方程序资源段提取 DJAPI.dll ..." DarkGray
    try {
        $b = [System.IO.File]::ReadAllBytes($exe)
        $pe = [BitConverter]::ToInt32($b, 0x3C)
        if ([BitConverter]::ToUInt32($b, $pe) -ne 0x00004550) { throw "不是 PE 文件" }
        $numSec = [BitConverter]::ToUInt16($b, $pe + 6)
        $optSize = [BitConverter]::ToUInt16($b, $pe + 20)
        $opt = $pe + 24
        $magic = [BitConverter]::ToUInt16($b, $opt)
        if ($magic -eq 0x10B) { $dd = $opt + 96 }
        elseif ($magic -eq 0x20B) { $dd = $opt + 112 }
        else { throw "未知的 PE 格式" }
        $rsrcRva = [BitConverter]::ToInt32($b, $dd + 16)
        $secTable = $opt + $optSize
        $sections = @()
        for ($i = 0; $i -lt $numSec; $i++) {
            $o = $secTable + $i * 40
            $sections += @{
                VA   = [BitConverter]::ToInt32($b, $o + 12)
                Raw  = [BitConverter]::ToInt32($b, $o + 20)
                Size = [BitConverter]::ToInt32($b, $o + 16)
            }
        }
        function RvaToOff([int]$rva) {
            foreach ($s in $sections) {
                if ($rva -ge $s.VA -and $rva -lt ($s.VA + $s.Size)) { return ($rva - $s.VA + $s.Raw) }
            }
            return -1
        }

        $bestOff = -1
        $bestSize = 0
        $stack = New-Object System.Collections.ArrayList
        [void]$stack.Add($rsrcRva)
        while ($stack.Count -gt 0) {
            $dirRva = $stack[$stack.Count - 1]
            $stack.RemoveAt($stack.Count - 1)
            $dirOff = RvaToOff $dirRva
            if ($dirOff -lt 0) { continue }
            $named = [BitConverter]::ToInt16($b, $dirOff + 12)
            $ided = [BitConverter]::ToInt16($b, $dirOff + 14)
            $count = $named + $ided
            for ($i = 0; $i -lt $count; $i++) {
                $e = $dirOff + 16 + $i * 8
                $off = [BitConverter]::ToInt32($b, $e + 4)
                if ($off -lt 0) {
                    [void]$stack.Add($rsrcRva + ($off -band 0x7FFFFFFF))
                } else {
                    $dataEntry = RvaToOff ($rsrcRva + $off)
                    if ($dataEntry -lt 0) { continue }
                    $dataRva = [BitConverter]::ToInt32($b, $dataEntry)
                    $size = [BitConverter]::ToInt32($b, $dataEntry + 4)
                    if ($size -lt 65536) { continue }
                    $dataOff = RvaToOff $dataRva
                    if ($dataOff -lt 0) { continue }
                    if ($b[$dataOff] -eq 0x4D -and $b[$dataOff + 1] -eq 0x5A) {
                        if ($size -gt $bestSize) { $bestSize = $size; $bestOff = $dataOff }
                    }
                }
            }
        }
        if ($bestOff -lt 0) { throw "资源段里没有找到 PE 资源" }
        $out = New-Object byte[] $bestSize
        [Array]::Copy($b, $bestOff, $out, 0, $bestSize)
        [System.IO.File]::WriteAllBytes($dll, $out)
    } catch {
        Say ("      [错误] 提取失败：" + $_.Exception.Message) Red
        return $false
    }
    $h = (Get-FileHash $dll -Algorithm SHA256).Hash
    if ($h -ne $dllSha) {
        Say ("      [错误] 提取出的 DJAPI.dll 哈希不符（" + $h.Substring(0, 12) + "...），已删除") Red
        Remove-Item $dll -Force -ErrorAction SilentlyContinue
        return $false
    }
    Say "      已提取 DJAPI.dll 并通过 SHA256 校验" Green
    return $true
}

# ---------- Win32 / XInput 辅助 ----------
$cs = @'
using System;
using System.Text;
using System.Runtime.InteropServices;

public class F710Win {
    public delegate bool EnumProc(IntPtr h, IntPtr l);
    [DllImport("user32.dll")] public static extern bool EnumWindows(EnumProc cb, IntPtr l);
    [DllImport("user32.dll")] public static extern bool EnumChildWindows(IntPtr p, EnumProc cb, IntPtr l);
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetWindowTextW(IntPtr h, StringBuilder s, int n);
    [DllImport("user32.dll")] public static extern IntPtr SendMessage(IntPtr h, uint m, IntPtr w, IntPtr l);

    public static string AllText(uint pid) {
        var sb = new StringBuilder();
        EnumWindows((h, l) => {
            uint p; GetWindowThreadProcessId(h, out p);
            if (p == pid) {
                EnumChildWindows(h, (ch, l2) => {
                    var t = new StringBuilder(300);
                    GetWindowTextW(ch, t, 300);
                    if (t.Length > 0) sb.Append(t.ToString()).Append("|");
                    return true;
                }, IntPtr.Zero);
            }
            return true;
        }, IntPtr.Zero);
        return sb.ToString();
    }

    public static bool ClickButton(uint pid, string text) {
        IntPtr found = IntPtr.Zero;
        EnumWindows((h, l) => {
            uint p; GetWindowThreadProcessId(h, out p);
            if (p == pid) {
                EnumChildWindows(h, (ch, l2) => {
                    var t = new StringBuilder(64);
                    GetWindowTextW(ch, t, 64);
                    if (t.ToString() == text && found == IntPtr.Zero) found = ch;
                    return true;
                }, IntPtr.Zero);
            }
            return true;
        }, IntPtr.Zero);
        if (found == IntPtr.Zero) return false;
        SendMessage(found, 0x00F5, IntPtr.Zero, IntPtr.Zero); // BM_CLICK
        return true;
    }
}

public class F710Pad {
    [StructLayout(LayoutKind.Sequential)] public struct G { public ushort b; public byte lt, rt; public short lx, ly, rx, ry; }
    [StructLayout(LayoutKind.Sequential)] public struct S { public uint pkt; public G g; }
    [DllImport("xinput1_4.dll")] public static extern uint XInputGetState(uint i, out S s);

    public static string Watch(int ms) {
        uint last = 0; bool first = true; int changes = 0;
        uint lastPkt = 0; ushort lastBtn = 0; short lx = 0, ly = 0;
        var sw = System.Diagnostics.Stopwatch.StartNew();
        while (sw.ElapsedMilliseconds < ms) {
            S s; uint r = XInputGetState(0, out s);
            if (r != 0) return "rc=" + r + " (未连接)";
            if (first) { first = false; last = s.pkt; }
            else if (s.pkt != last) {
                changes++; last = s.pkt;
                lastBtn = s.g.b; lx = s.g.lx; ly = s.g.ly;
            }
            lastPkt = s.pkt;
            System.Threading.Thread.Sleep(20);
        }
        return "changes=" + changes + " pkt=" + lastPkt + " btn=0x" + lastBtn.ToString("X4") + " LX=" + lx + " LY=" + ly;
    }
}
'@
Add-Type -TypeDefinition $cs -Language CSharp

# ---------- 设备检测 ----------
function Get-ReceiverState {
    $devs = @(Get-CimInstance Win32_PnPEntity -ErrorAction SilentlyContinue |
        Where-Object { $_.PNPDeviceID -match 'VID_046D&PID_C2(1F|19|2F)' })
    $normal = @($devs | Where-Object { $_.PNPDeviceID -match '^USB\\VID_046D&PID_C2(1F|19)\\' })
    $dfu    = @($devs | Where-Object { $_.PNPDeviceID -match '^USB\\VID_046D&PID_C22F\\' })
    [pscustomobject]@{ Normal = $normal; DFU = $dfu }
}

function Get-Serial([string]$pnp) {
    $parts = $pnp -split '\\'
    return $parts[$parts.Length - 1]
}

function Test-PadInput {
    Say ""
    Say "  验证手柄：请在 6 秒内按住手柄任意键 / 推摇杆 ..." Cyan
    $r = [F710Pad]::Watch(6000)
    Say ("  XInput: " + $r) DarkGray
    if ($r -match "changes=0" -or $r -match "rc=1167") {
        Say "  [提示] 没收到输入。手柄可能休眠了，按一下中间的 Logitech 键再试；或检查是否拨在 X 档。" Yellow
    } else {
        Say "  [通过] 收到手柄输入" Green
    }
}

# ============================================================
#  主流程
# ============================================================
Say ""
Say "==============================================" Cyan
Say "  Logitech F710 配对工具" Cyan
Say "==============================================" Cyan
Say ""

Say "[1/4] 检查官方程序与 DJAPI.dll ..." DarkGray
if (-not (Test-Path $exe)) { if (-not (Get-OfficialExe)) { exit 1 } }
else { Say "      官方程序已就绪" DarkGray }
if (-not (Test-Path $dll)) { if (-not (Expand-Djapi)) { exit 1 } }
else { Say "      DJAPI.dll 已就绪" DarkGray }

$st = Get-ReceiverState

if ($st.DFU.Count -gt 0) {
    Say ""
    Say "  [危险] 检测到接收器处于 DFU 模式 (PID_C22F)：" Red
    foreach ($d in $st.DFU) { Say ("         " + $d.PNPDeviceID) Red }
    Say ""
    Say "  这个状态下接收器的射频是关闭的，配对必然失败；" Yellow
    Say "  继续写入可能把它彻底写死在 bootloader 里。" Yellow
    Say "  已拒绝执行。请拔掉它，换一只正常的（PID_C21F）。" Yellow
    Say ""
    exit 2
}

if ($st.Normal.Count -eq 0) {
    Say ""
    Say "  [未检测到接收器] 请插入接收器（正常应为 PID_C21F），然后重新运行。" Yellow
    Say ""
    exit 3
}

if ($st.Normal.Count -gt 1) {
    Say ""
    Say ("  [注意] 检测到 " + $st.Normal.Count + " 个接收器，一次只能配一个。") Yellow
    Say "         请只保留要配对的那个，其余拔掉。" Yellow
    Say ""
    exit 4
}

$serial = Get-Serial $st.Normal[0].PNPDeviceID
Say ("[2/4] 接收器正常：" + $st.Normal[0].PNPDeviceID) Green

if ($Diagnose) {
    Say ""
    Say "  诊断模式，不做任何操作。" Cyan
    Say ""
    exit 0
}

# ---------- 修复 %TEMP%\DJAPI.dll ----------
Say "[3/4] 检查 %TEMP%\DJAPI.dll ..." DarkGray
$need = $true
if (Test-Path $tempDll) {
    try {
        if ((Get-FileHash $tempDll -Algorithm SHA256).Hash -eq $dllSha) { $need = $false }
    } catch {}
}
if ($need) { Copy-Item $dll $tempDll -Force; Say "      已写入 $tempDll" Green }
else { Say "      已就绪（哈希一致），跳过" DarkGray }

# ---------- 启动官方程序 ----------
Say "[4/4] 启动配对 ..." DarkGray
Get-Process | Where-Object { $_.ProcessName -like "F710ConnectUtility*" } |
    Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 500

$p = Start-Process -FilePath $exe -PassThru
Say ("      已启动官方程序 (pid=" + $p.Id + ")") DarkGray
Start-Sleep -Seconds 3

# ---------- 自动点“继续” ----------
if (-not $NoAuto) {
    $ready = $false
    for ($i = 0; $i -lt 16; $i++) {
        $clicked = $false
        foreach ($label in @("继续", "Continue")) {
            if ([F710Win]::ClickButton([uint32]$p.Id, $label)) { $clicked = $true; break }
        }
        if ($clicked) {
            Start-Sleep -Milliseconds 700
            $t = [F710Win]::AllText([uint32]$p.Id)
            if ($t -match "取出 F710 中的电池" -or ($t -match "(?i)battery" -and $t -match "(?i)\bDone\b")) {
                $ready = $true; break
            }
        }
        Start-Sleep -Milliseconds 500
    }
    if ($ready) { Say "      已自动点击「继续」" DarkGray }
    else { Say "      [注意] 没点到「继续」，请在窗口里手动点一下" Yellow }
} else {
    Say "      请手动点击窗口里的「继续」" Yellow
}

Say ""
Say "  请按顺序操作：" Cyan
Say "    1) 拔下接收器"
Say "    2) 取出一节电池（让手柄彻底断电）"
Say "    3) 把接收器插回同一个 USB 口"
Say "    4) 30 秒内把电池装回手柄"
Say "  成功后界面下方会出现「已连接」。" Green
Say "  等待配对结果（最长 5 分钟，可随时 Ctrl+C）..." DarkGray

$deadline = (Get-Date).AddMinutes(5)
$lastCount = ""
$result = "timeout"
while ((Get-Date) -lt $deadline) {
    if (-not (Get-Process -Id $p.Id -ErrorAction SilentlyContinue)) {
        $result = "exited"; break
    }
    $t = [F710Win]::AllText([uint32]$p.Id)
    if ($t -match "已连接" -or $t -match "(?i)\bConnected\b") { $result = "success"; break }
    if ($t -match "(?:重新插入电池|(?i)(?:re)?insert (?:the )?battery)\s*(\d+)") {
        $n = $Matches[1]
        if ($n -ne $lastCount) {
            if ($n -ne "0") { Say ("      倒计时 " + $n + " 秒 ...") DarkGray }
            $lastCount = $n
        }
        if ($n -eq "0") { $lastCount = "" }
    }
    Start-Sleep -Milliseconds 600
}

if ($result -eq "success") {
    Say ""
    Say ("  [成功] 界面显示「已连接」（接收器 " + $serial + "）") Green
    if ($Verify) { Test-PadInput }
    Say ""
    Say "  配对完成，可以关闭这个窗口了。" Green
    Say "  验证方法：Win+R -> joy.cpl -> 属性 -> 动动摇杆/按按键。" DarkGray
    Say ""
    exit 0
}
elseif ($result -eq "exited") {
    Say "  [失败] 官方程序意外退出" Red
    exit 5
}
else {
    Say "  [超时] 5 分钟内未出现「已连接」" Yellow
    Say "  工具窗口仍开着，可直接从第 1 步重试；或关闭后重新运行本工具。" Yellow
    exit 6
}

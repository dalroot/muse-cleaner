# Captures the GUI window on a Windows CI runner so a pull request can
# show the real rendered UI (GDI+ text shaping included) without anyone
# booting Windows by hand. Usage:
#   ci-screenshot.ps1 -Exe .\muse-cleaner-gui.exe -Lang fa -Out gui-fa.png
#
# The window is captured with PrintWindow (PW_RENDERFULLCONTENT) instead
# of a screen copy, so the full window lands in the PNG even when the
# runner's 1024x768 desktop would clip it behind the taskbar.
param(
    [Parameter(Mandatory = $true)][string]$Exe,
    [Parameter(Mandatory = $true)][string]$Lang,
    [Parameter(Mandatory = $true)][string]$Out
)

Add-Type -AssemblyName System.Drawing
Add-Type @"
using System;
using System.Runtime.InteropServices;
public static class WinCap {
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr hWnd, out RECT rect);
    [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr hWnd, IntPtr hdc, uint flags);
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hWnd);
    public struct RECT { public int Left, Top, Right, Bottom; }
}
"@

$env:MUSECLEANER_LANG = $Lang
$proc = Start-Process -FilePath $Exe -PassThru
try {
    # Let the window paint, the async status land, and the doll decode.
    Start-Sleep -Seconds 8
    $proc.Refresh()
    $hwnd = $proc.MainWindowHandle
    if ($hwnd -eq [IntPtr]::Zero) { throw "GUI window not found" }
    [WinCap]::SetForegroundWindow($hwnd) | Out-Null
    Start-Sleep -Milliseconds 500
    $rect = New-Object WinCap+RECT
    [WinCap]::GetWindowRect($hwnd, [ref]$rect) | Out-Null
    $w = $rect.Right - $rect.Left
    $h = $rect.Bottom - $rect.Top
    $bmp = New-Object System.Drawing.Bitmap($w, $h)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $hdc = $g.GetHdc()
    # PW_RENDERFULLCONTENT = 2: render the window's own content.
    $ok = [WinCap]::PrintWindow($hwnd, $hdc, 2)
    $g.ReleaseHdc($hdc)
    if (-not $ok) { throw "PrintWindow failed" }
    $bmp.Save($Out, [System.Drawing.Imaging.ImageFormat]::Png)
    $g.Dispose()
    $bmp.Dispose()
    Write-Host "saved $Out (${w}x${h})"
}
finally {
    if (-not $proc.HasExited) {
        Stop-Process -Id $proc.Id -Force
    }
    # The single-instance mutex must be gone before the next capture.
    Start-Sleep -Seconds 2
}

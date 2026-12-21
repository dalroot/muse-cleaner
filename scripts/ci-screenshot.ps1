# Captures the GUI window on a Windows CI runner so a pull request can
# show the real rendered UI (GDI+ text shaping included) without anyone
# booting Windows by hand. Usage:
#   ci-screenshot.ps1 -Exe .\muse-cleaner-gui.exe -Lang fa -Out gui-fa.png
param(
    [Parameter(Mandatory = $true)][string]$Exe,
    [Parameter(Mandatory = $true)][string]$Lang,
    [Parameter(Mandatory = $true)][string]$Out
)

$env:MUSECLEANER_LANG = $Lang
$proc = Start-Process -FilePath $Exe -PassThru
try {
    # Let the window paint, the async status land, and the doll decode.
    Start-Sleep -Seconds 8
    Add-Type -AssemblyName System.Drawing
    Add-Type -AssemblyName System.Windows.Forms
    $bounds = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds
    $bmp = New-Object System.Drawing.Bitmap($bounds.Width, $bounds.Height)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.CopyFromScreen($bounds.Location, [System.Drawing.Point]::Empty, $bounds.Size)
    $bmp.Save($Out, [System.Drawing.Imaging.ImageFormat]::Png)
    $g.Dispose()
    $bmp.Dispose()
    Write-Host "saved $Out ($($bounds.Width)x$($bounds.Height))"
}
finally {
    if (-not $proc.HasExited) {
        Stop-Process -Id $proc.Id -Force
    }
    # The single-instance mutex must be gone before the next capture.
    Start-Sleep -Seconds 2
}

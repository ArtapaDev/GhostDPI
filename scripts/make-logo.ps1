# Draws GhostDPI's mark (the geometry of assets\logo.svg) with GDI+ and writes app\ghostdpi.ico,
# assets\logo-256.png and the setup's images: assets\setup-side-*.png (the Finished page's left
# panel) and assets\setup-small-*.png (the inner pages' corner). The outputs are committed; run
# this again only after changing the mark. Copyright (c) 2026 Artapa. MIT License (LICENSE).
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing
$root   = Split-Path $PSScriptRoot -Parent
$assets = Join-Path $root 'assets'

$Ring = 65      # ring width outside the shield's edge, in units of the 1000-unit tile
$Gap  = 52      # dark gap between the ring and the shield

function Get-Color([string]$Hex, [int]$Alpha = 255) {
    [Drawing.Color]::FromArgb($Alpha, [Drawing.ColorTranslator]::FromHtml($Hex))
}

# A linear gradient that keeps its end colours past the ends, as SVG does (GDI+ would repeat it).
function New-Gradient([float]$X1, [float]$Y1, [float]$X2, [float]$Y2, [object[]]$Stops) {
    $dx = $X2 - $X1; $dy = $Y2 - $Y1
    $p1 = New-Object Drawing.PointF(($X1 - $dx), ($Y1 - $dy))
    $p2 = New-Object Drawing.PointF(($X2 + $dx), ($Y2 + $dy))
    $first = Get-Color $Stops[0][1]; $last = Get-Color $Stops[-1][1]
    $brush = New-Object Drawing.Drawing2D.LinearGradientBrush($p1, $p2, $first, $last)
    $colors = @($first); $pos = @([float]0)
    foreach ($s in $Stops) { $colors += Get-Color $s[1]; $pos += [float](($s[0] + 1) / 3) }
    $colors += $last; $pos += [float]1
    $blend = New-Object Drawing.Drawing2D.ColorBlend($colors.Count)
    $blend.Colors = $colors; $blend.Positions = $pos
    $brush.InterpolationColors = $blend
    return $brush
}

function New-RoundRect([float]$X, [float]$Y, [float]$W, [float]$H, [float]$R) {
    $p = New-Object Drawing.Drawing2D.GraphicsPath
    $d = 2 * $R
    $p.AddArc($X, $Y, $d, $d, 180, 90); $p.AddArc($X + $W - $d, $Y, $d, $d, 270, 90)
    $p.AddArc($X + $W - $d, $Y + $H - $d, $d, $d, 0, 90); $p.AddArc($X, $Y + $H - $d, $d, $d, 90, 90)
    $p.CloseFigure()
    return $p
}

function New-Shield {
    $p = New-Object Drawing.Drawing2D.GraphicsPath
    $p.AddBezier(500, 205, 592, 244, 680, 268, 748, 282)
    $p.AddLine(748, 282, 748, 492)
    $p.AddBezier(748, 492, 748, 644, 644, 748, 500, 808)
    $p.AddBezier(500, 808, 356, 748, 252, 644, 252, 492)
    $p.AddLine(252, 492, 252, 282)
    $p.AddBezier(252, 282, 320, 268, 408, 244, 500, 205)
    $p.CloseFigure()
    return $p
}

# The tile, ring, gap, shield and packet bars, Size pixels wide, at the current origin.
function Draw-Mark([Drawing.Graphics]$G, [float]$Size) {
    $state = $G.Save()
    $G.ScaleTransform($Size / 1000, $Size / 1000)
    $dark = New-Object Drawing.SolidBrush (Get-Color '#181818')
    $G.FillPath($dark, (New-RoundRect 0 0 1000 1000 225))
    $shield = New-Shield
    $ringBrush = New-Gradient 200 160 800 840 @(@(0, '#34d399'), @(0.5, '#10b981'), @(1, '#0d9488'))
    $ringPen = New-Object Drawing.Pen($ringBrush, (2 * ($Ring + $Gap))); $ringPen.LineJoin = 'Round'
    $G.FillPath($ringBrush, $shield); $G.DrawPath($ringPen, $shield)
    $gapPen = New-Object Drawing.Pen((Get-Color '#181818'), (2 * $Gap)); $gapPen.LineJoin = 'Round'
    $G.FillPath($dark, $shield); $G.DrawPath($gapPen, $shield)
    $G.FillPath((New-Gradient 500 205 500 808 @(@(0, '#ffffff'), @(0.55, '#e6fff5'), @(1, '#a7f3d0'))), $shield)
    foreach ($b in @(@(352, 424, 116), @(514, 424, 134), @(352, 514, 176), @(574, 514, 74))) {
        $G.FillPath($dark, (New-RoundRect $b[0] $b[1] $b[2] 46 23))
    }
    $G.Restore($state)
}

function New-Canvas([int]$W, [int]$H) {
    $bmp = New-Object Drawing.Bitmap($W, $H, [Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $g = [Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = 'AntiAlias'; $g.PixelOffsetMode = 'HighQuality'
    $g.CompositingQuality = 'HighQuality'; $g.TextRenderingHint = 'AntiAlias'
    return $bmp, $g
}

function Get-MarkBitmap([int]$Size, [float]$Inset = 0) {
    $bmp, $g = New-Canvas $Size $Size
    $g.TranslateTransform($Size * $Inset, $Size * $Inset)
    Draw-Mark $g ($Size * (1 - 2 * $Inset))
    $g.Dispose()
    return $bmp
}

function Get-PngBytes([Drawing.Bitmap]$Bmp) {
    $ms = New-Object IO.MemoryStream
    $Bmp.Save($ms, [Drawing.Imaging.ImageFormat]::Png)
    return , $ms.ToArray()
}

# A 32-bit DIB with its AND mask, as icon files store every image below 256 px (.NET's Icon cannot
# turn a smaller PNG image back into a bitmap).
function Get-DibBytes([Drawing.Bitmap]$Bmp) {
    $w = $Bmp.Width; $h = $Bmp.Height
    $data = $Bmp.LockBits((New-Object Drawing.Rectangle(0, 0, $w, $h)), 'ReadOnly', 'Format32bppArgb')
    $px = New-Object byte[] ($data.Stride * $h)
    [Runtime.InteropServices.Marshal]::Copy($data.Scan0, $px, 0, $px.Length)
    $stride = $data.Stride
    $Bmp.UnlockBits($data)
    $maskStride = [int][Math]::Floor(($w + 31) / 32) * 4
    $ms = New-Object IO.MemoryStream
    $bw = New-Object IO.BinaryWriter($ms)
    foreach ($v in 40, $w, (2 * $h)) { $bw.Write([int]$v) }
    $bw.Write([int16]1); $bw.Write([int16]32)
    foreach ($v in 0, ($w * $h * 4 + $maskStride * $h), 0, 0, 0, 0) { $bw.Write([int]$v) }
    for ($y = $h - 1; $y -ge 0; $y--) { $bw.Write($px, $y * $stride, $w * 4) }
    for ($y = $h - 1; $y -ge 0; $y--) {
        $row = New-Object byte[] $maskStride
        for ($x = 0; $x -lt $w; $x++) {
            if ($px[$y * $stride + $x * 4 + 3] -eq 0) { $row[[int][Math]::Floor($x / 8)] = $row[[int][Math]::Floor($x / 8)] -bor (0x80 -shr ($x % 8)) }
        }
        $bw.Write($row)
    }
    $bw.Flush()
    return , $ms.ToArray()
}

function Save-Icon([string]$Path, [int[]]$Sizes) {
    $images = foreach ($s in $Sizes) {
        $bmp = Get-MarkBitmap $s
        , $(if ($s -ge 256) { Get-PngBytes $bmp } else { Get-DibBytes $bmp })
        $bmp.Dispose()
    }
    $fs = [IO.File]::Create($Path)
    $bw = New-Object IO.BinaryWriter($fs)
    $bw.Write([int16]0); $bw.Write([int16]1); $bw.Write([int16]$Sizes.Count)
    $offset = 6 + 16 * $Sizes.Count
    for ($i = 0; $i -lt $Sizes.Count; $i++) {
        $s = $Sizes[$i]; $len = $images[$i].Length
        $bw.Write([byte]($s % 256)); $bw.Write([byte]($s % 256)); $bw.Write([byte]0); $bw.Write([byte]0)
        $bw.Write([int16]1); $bw.Write([int16]32); $bw.Write([int]$len); $bw.Write([int]$offset)
        $offset += $len
    }
    foreach ($img in $images) { $bw.Write($img) }
    $bw.Close()
}

# The Finished page's left panel: the mark over a soft green glow on a dark ground, the name below.
function Save-SideImage([int]$W, [int]$H, [string]$Path) {
    $bmp, $g = New-Canvas $W $H
    $g.FillRectangle((New-Gradient 0 0 0 $H @(@(0, '#222222'), @(1, '#121212'))), 0, 0, $W, $H)
    $size = $W * 0.5; $cx = $W / 2; $cy = $H * 0.36
    $glow = New-Object Drawing.Drawing2D.GraphicsPath
    $r = $size * 1.25
    $glow.AddEllipse(($cx - $r), ($cy - $r), (2 * $r), (2 * $r))
    $pgb = New-Object Drawing.Drawing2D.PathGradientBrush($glow)
    $pgb.CenterColor = Get-Color '#10b981' 80
    $pgb.SurroundColors = @(Get-Color '#10b981' 0)
    $g.FillPath($pgb, $glow)
    $g.TranslateTransform(($cx - $size / 2), ($cy - $size / 2))
    Draw-Mark $g $size
    $g.ResetTransform()
    $font = New-Object Drawing.Font('Segoe UI Semibold', ($W * 0.105), [Drawing.FontStyle]::Regular, [Drawing.GraphicsUnit]::Pixel)
    $fmt = New-Object Drawing.StringFormat
    $fmt.Alignment = 'Center'
    $g.DrawString('GhostDPI', $font, (New-Object Drawing.SolidBrush (Get-Color '#f5f5f5')),
        (New-Object Drawing.RectangleF(0, ($cy + $size / 2 + $W * 0.09), $W, ($W * 0.2))), $fmt)
    $g.Dispose()
    $bmp.Save($Path, [Drawing.Imaging.ImageFormat]::Png)
    $bmp.Dispose()
}

Save-Icon (Join-Path $root 'app\ghostdpi.ico') @(16, 20, 24, 32, 40, 48, 64, 96, 128, 256)
$logo = Get-MarkBitmap 256
$logo.Save((Join-Path $assets 'logo-256.png'), [Drawing.Imaging.ImageFormat]::Png)
$logo.Dispose()
# Inno Setup 7 picks the image that best fits the area at the current DPI (100%, 150%, 200%, 250%).
foreach ($size in @(@(202, 386), @(336, 643), @(430, 824), @(534, 1022))) {
    Save-SideImage $size[0] $size[1] (Join-Path $assets "setup-side-$($size[0]).png")
}
foreach ($s in 58, 77, 97, 116, 159) {
    $bmp = Get-MarkBitmap $s 0.04
    $bmp.Save((Join-Path $assets "setup-small-$s.png"), [Drawing.Imaging.ImageFormat]::Png)
    $bmp.Dispose()
}
Get-ChildItem -LiteralPath $assets -File | ForEach-Object { '{0,-24} {1,8:N0} bytes' -f $_.Name, $_.Length }
'{0,-24} {1,8:N0} bytes' -f 'app\ghostdpi.ico', (Get-Item -LiteralPath (Join-Path $root 'app\ghostdpi.ico')).Length

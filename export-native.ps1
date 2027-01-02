# Unpack a completed native recovery receipt. Never replace an existing exhibit.
param([Parameter(Mandatory=$true)][string]$Disk, [Parameter(Mandatory=$true)][string]$Output)
$ErrorActionPreference = 'Stop'
$src = [IO.File]::OpenRead([IO.Path]::GetFullPath($Disk))
$sha = [Security.Cryptography.SHA256]::Create()
$base = [IO.Path]::GetFullPath($Output)
$temp = $null
try {
    $head = New-Object byte[] 1024
    if ($src.Read($head,0,512) -ne 512) { throw 'Missing volume label' }
    $index = 0
    while ($src.Position -lt $src.Length) {
    if ($src.Read($head,512,512) -ne 512) { throw 'Truncated receipt' }
    if ($head[512] -eq 0 -and ($head[512..1023] -ne 0).Count -eq 0) { break }
    $index++
    if ($index -gt 512) { throw 'Too many receipts' }
    $Output = $base
    if ($index -gt 1) {
        $Output = Join-Path ([IO.Path]::GetDirectoryName($base)) ('exhibit-{0:D3}.bin' -f $index)
    }
    $temp = $Output + '.' + [guid]::NewGuid() + '.part'
    if (
        [Text.Encoding]::ASCII.GetString($head,0,8) -cne 'DTOUT058' -or
        [Text.Encoding]::ASCII.GetString($head,512,8) -cne 'DTCOPY58') {
        throw 'No completed native recovery receipt'
    }
    $seal = [BitConverter]::ToString($sha.ComputeHash($head,512,480))
    if ($seal -ne [BitConverter]::ToString($head,992,32)) { throw 'Bad receipt hash' }
    $remaining = [long][BitConverter]::ToUInt32($head,520)
    if (!$remaining -or $remaining -gt ($src.Length - $src.Position) -or
        $src.Length -ne ([long][BitConverter]::ToUInt32($head,8)*512)) { throw 'Bad exhibit size' }
    $file = [IO.File]::Open($temp,'CreateNew','Write','None')
    try {
        $buf = New-Object byte[] 65536
        while ($remaining -gt 0) {
            $n = $src.Read($buf,0,[int][Math]::Min([long]$buf.Length,$remaining))
            if (!$n) { throw 'Truncated payload' }
            $file.Write($buf,0,$n)
            $remaining -= $n
        }
        $file.Flush($true)
    } finally { $file.Dispose() }
    $check = [IO.File]::OpenRead($temp)
    try { $hash = [BitConverter]::ToString($sha.ComputeHash($check)) }
    finally { $check.Dispose() }
    if ($hash -ne [BitConverter]::ToString($head,544,32)) { throw 'Bad exhibit hash' }
    [IO.File]::Move($temp,[IO.Path]::GetFullPath($Output))
    Write-Host "Verified $Output SHA-256 $($hash.Replace('-',''))"
    $src.Position = [long]([Math]::Ceiling($src.Position / 512.0) * 512)
    }
    if ($index -eq 0) { throw 'No completed native recovery receipt' }
} finally {
    $src.Dispose()
    $sha.Dispose()
    if ($temp -and [IO.File]::Exists($temp)) { [IO.File]::Delete($temp) }
}

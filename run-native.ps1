# Standalone FAT32, NTFS and ext4 workbench. QEMU opens the input behind a disposable overlay.
param([Parameter(Mandatory=$true)][string]$Source, [switch]$SkipBuild)
$ErrorActionPreference = 'Stop'
$item = Get-Item -LiteralPath $Source -ErrorAction Stop
if (!($item -is [IO.FileInfo]) -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
    $item.Length % 512 -or $item.Length -lt 32MB -or $item.Length -gt 128GB) {
    throw 'Select an offline raw FAT32, NTFS or ext4 partition image (32 MiB to 128 GiB)'
}
Push-Location $PSScriptRoot
try {
    $boot = 'target/x86_64-deviltalk/debug/bootimage-deviltalk.bin'
    if (!$SkipBuild) {
        if (!(Test-Path src/auth_config.rs)) { throw 'Run .\setup-auth.ps1 first' }
        & .\build-user.ps1
        cargo bootimage --features notes-disk
        if ($LASTEXITCODE) { throw 'Kernel build failed' }
    }
    if (!(Test-Path -LiteralPath $boot -PathType Leaf)) { throw 'Missing boot image' }
    $session = "dfir-cases/native-$([guid]::NewGuid())"
    New-Item -ItemType Directory -Path $session -Force | Out-Null
    $disk = "$session/output.img"
    $count = [uint32]([Math]::Min([long]$item.Length,[long]4GB)/512 + 2)
    $f = [IO.File]::Open($disk,'CreateNew','Write','None')
    try {
        $f.SetLength([long]$count*512)
        $f.Write([Text.Encoding]::ASCII.GetBytes('DTOUT058'),0,8)
        $f.Write([BitConverter]::GetBytes($count),0,4)
    } finally { $f.Dispose() }
    $f = [IO.File]::Open("$session/notes.img",'CreateNew','Write','None')
    try {
        $f.SetLength(1MB)
        $f.Write([Text.Encoding]::ASCII.GetBytes('DT-NOTES-V1-QEMU'),0,16)
    } finally { $f.Dispose() }
    $inputPath = $item.FullName.Replace(',',',,')
    Write-Host "Session $session. Log in as operator and run dfir."
    $opts = @("-machine","pc","-cpu","max","-vga","std","-smp","1","-nic","none",
              "-serial","file:$session/serial.log","-no-reboot",
              "-fw_cfg","name=opt/deviltalk/fat58,string=1",
              "-drive","format=raw,if=ide,index=0,snapshot=on,file=$boot",
              "-drive","format=raw,if=ide,index=1,file=$session/notes.img",
              "-drive","format=raw,if=ide,index=2,snapshot=on,file=$inputPath",
              "-drive","format=raw,if=ide,index=3,file=$disk")
    & qemu-system-x86_64 @opts
    if ($LASTEXITCODE) { throw 'QEMU failed' }
    $f = [IO.File]::OpenRead($disk)
    try { $f.Position = 512; $published = $f.ReadByte() }
    finally { $f.Dispose() }
    if ($published) {
        & .\export-native.ps1 -Disk (Resolve-Path $disk).Path -Output (Join-Path (Resolve-Path $session).Path 'exhibit.bin')
    } else { Write-Host 'No completed recovery in this session.' }
} finally { Pop-Location }

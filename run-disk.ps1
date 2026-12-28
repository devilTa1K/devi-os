# QEMU only. Use a dedicated regular file, never a physical drive.
$ErrorActionPreference = "Stop"
Push-Location $PSScriptRoot
try {
    if (-not (Test-Path src/auth_config.rs)) { throw 'Run .\setup-auth.ps1 once first.' }
    & .\build-user.ps1
    cargo bootimage --features notes-disk
    if ($LASTEXITCODE) { throw 'Kernel image build failed' }
    $boot = 'target/x86_64-deviltalk/debug/bootimage-deviltalk.bin'
    if (-not (Test-Path -LiteralPath $boot -PathType Leaf)) { throw "Missing $boot" }
    $disk = Join-Path $PSScriptRoot 'deviltalk-notes.img'
    $tag = 'DT-NOTES-V1-QEMU'
    if (-not (Test-Path -LiteralPath $disk)) {
        $file = [IO.File]::Open($disk, 'CreateNew', 'Write', 'None')
        try {
            $file.SetLength(1MB)
            $file.Write([Text.Encoding]::ASCII.GetBytes($tag), 0, 16)
            $file.Flush()
        } finally { $file.Dispose() }
    }
    $item = Get-Item -LiteralPath $disk
    if ($item.Length -ne 1MB -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Refusing unexpected disk file'
    }
    $file = [IO.File]::OpenRead($disk)
    try {
        $head = New-Object byte[] 512
        if ($file.Read($head,0,512) -ne 512 -or [Text.Encoding]::ASCII.GetString($head,0,16) -cne $tag) {
            throw 'Wrong disk signature'
        }
    } finally { $file.Dispose() }
    & qemu-system-x86_64 -machine pc -vga std -cpu max -smp 1 -no-reboot -serial file:serial.log -drive "format=raw,if=ide,index=0,snapshot=on,file=$boot" -drive "format=raw,if=ide,index=1,file=deviltalk-notes.img"
    if ($LASTEXITCODE) { throw "QEMU exited with code $LASTEXITCODE" }
} finally { Pop-Location }

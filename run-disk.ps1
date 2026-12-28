# QEMU only. Use a dedicated regular file, never a physical drive.
param([switch]$Network)
$ErrorActionPreference = "Stop"
Push-Location $PSScriptRoot
try {
    if (-not (Test-Path src/auth_config.rs)) { throw 'Run .\setup-auth.ps1 once first.' }
    & .\build-user.ps1
    cargo bootimage --features notes-disk
    if ($LASTEXITCODE) { throw 'Kernel image build failed' }
    $boot = 'target/x86_64-deviltalk/debug/bootimage-deviltalk.bin'
    if (-not (Test-Path -LiteralPath $boot -PathType Leaf)) { throw "Missing $boot" }
    function Initialize-GuestImage($name, $tag) {
        $disk = Join-Path $PSScriptRoot $name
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
    }
    Initialize-GuestImage 'deviltalk-notes.img' 'DT-NOTES-V1-QEMU'
    Initialize-GuestImage 'deviltalk-files.img' 'DT-FILES-V1-QEMU'
    $nic = @("-nic", "none")
    if ($Network) { $nic = @("-nic", "user,model=rtl8139") }
    & qemu-system-x86_64 @nic -machine pc -vga std -cpu max -smp 1 -no-reboot -serial file:serial.log -drive "format=raw,if=ide,index=0,snapshot=on,file=$boot" -drive "format=raw,if=ide,index=1,file=deviltalk-notes.img" -drive "format=raw,if=ide,index=2,file=deviltalk-files.img"
    if ($LASTEXITCODE) { throw "QEMU exited with code $LASTEXITCODE" }
} finally { Pop-Location }

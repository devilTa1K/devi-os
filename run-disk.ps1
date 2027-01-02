# QEMU only. Use a dedicated regular file, never a physical drive.
param([string]$Dfir, [switch]$DfirRaw, [int]$DfirPartition, [string]$DfirFatId, [string]$DfirRuns, [string]$DfirHash, [switch]$Audio, [string]$Media, [switch]$SyncStore, [switch]$Network, [switch]$LargeFiles, [switch]$PrepareOnly, [switch]$AllowRestart, [switch]$SkipBuild)
$ErrorActionPreference = "Stop"
Push-Location $PSScriptRoot
try {
    if (!$PrepareOnly) {
        if (-not (Test-Path src/auth_config.rs)) { throw 'Run .\setup-auth.ps1 once first.' }
        if (!$SkipBuild) {
            & .\build-user.ps1
            cargo bootimage --features notes-disk
            if ($LASTEXITCODE) { throw 'Kernel image build failed' }
        }
        if ($SyncStore) {
            python .\feed.py
            if ($LASTEXITCODE) { throw 'Store sync failed. Restart without -SyncStore to use the previous catalog.' }
        }
        python .\dpm.py catalog
        if ($LASTEXITCODE) { throw 'Store catalog failed' }
        $boot = 'target/x86_64-deviltalk/debug/bootimage-deviltalk.bin'
        if (-not (Test-Path -LiteralPath $boot -PathType Leaf)) { throw "Missing $boot" }
    }
    function Initialize-GuestImage($name, $tag, $second = $null) {
        $size = if ($second) { 2MB } else { 1MB }
        $disk = Join-Path $PSScriptRoot $name
        if (-not (Test-Path -LiteralPath $disk)) {
            $file = [IO.File]::Open($disk, 'CreateNew', 'Write', 'None')
            try {
                $file.SetLength($size)
                $file.Write([Text.Encoding]::ASCII.GetBytes($tag), 0, 16)
                if ($second) {
                    $file.Position = 1MB
                    $file.Write([Text.Encoding]::ASCII.GetBytes($second), 0, 16)
                }
                $file.Flush()
            } finally { $file.Dispose() }
        }
        $item = Get-Item -LiteralPath $disk
        if ($item.Length -ne $size -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'Refusing unexpected disk file'
        }
        $file = [IO.File]::OpenRead($disk)
        try {
            $head = New-Object byte[] 512
            if ($file.Read($head,0,512) -ne 512 -or [Text.Encoding]::ASCII.GetString($head,0,16) -cne $tag) {
                throw 'Wrong disk signature'
            }
            if ($second) {
                $file.Position = 1MB
                if ($file.Read($head,0,512) -ne 512 -or [Text.Encoding]::ASCII.GetString($head,0,16) -cne $second) {
                    throw 'Wrong second partition signature'
                }
            }
        } finally { $file.Dispose() }
    }
    Initialize-GuestImage 'deviltalk-notes.img' 'DT-NOTES-V1-QEMU'
    $shared = 'deviltalk-files.img'
    if ($LargeFiles) {
        $shared = 'deviltalk-files-v2.img'
        if (!(Test-Path -LiteralPath $shared) -and (Test-Path -LiteralPath 'deviltalk-files.img')) {
            python .\upgrade_files.py
            if ($LASTEXITCODE) { throw 'Could not copy the old files volume' }
        }
        Initialize-GuestImage $shared 'DT-FILES-V2-QEMU'
    } else {
        Initialize-GuestImage $shared 'DT-FILES-V1-QEMU'
    }
    Initialize-GuestImage 'deviltalk-homes.img' 'DT-ADMIN-V1-QEMU' 'DT-STAFF-V1-QEMU'
    if ($PrepareOnly) { return }
    $nic = @("-nic", "none")
    if ($Network) {
        python .\tls\roots.py
        if ($LASTEXITCODE) { throw 'TLS root export failed' }
        $nic = @("-nic", "user,model=rtl8139", "-fw_cfg", "name=opt/deviltalk/roots,file=target/tls-roots.bin")
    }
    # Keep the previous host capture before QEMU opens serial.log for writing.
    $serial = Join-Path $PSScriptRoot 'serial.log'
    if (Test-Path -LiteralPath $serial) {
        $previous = Get-Item -LiteralPath $serial
        if ($previous.PSIsContainer -or ($previous.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'Expected a regular serial.log'
        }
        if ($previous.Length -gt 0) {
            $dir = [IO.Directory]::CreateDirectory((Join-Path $PSScriptRoot 'audit-captures'))
            if ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unexpected capture directory' }
            $timestamp = $previous.LastWriteTimeUtc.ToString('yyyyMMdd-HHmmss')
            $backup = Join-Path $dir.FullName "$timestamp-$([guid]::NewGuid()).log"
            [IO.File]::Copy($serial, $backup, $false)
            Write-Host "Previous capture saved to $backup"
        }
    }
    $reset = @("-no-reboot")
    if ($AllowRestart) { $reset = @() }
    $machine = "pc"
    $sound = @()
    $mediaArgs = @()
    if ($Audio) {
        $machine = "pc,pcspk-audiodev=devsound"
        $sound = @("-audiodev","dsound,id=devsound","-device","AC97,audiodev=devsound")
    }
    if ($Media) {
        $item = Get-Item -LiteralPath $Media -ErrorAction Stop
        if (!($item -is [IO.FileInfo]) -or $item.Length -lt 1 -or $item.Length -gt 4194304) {
            throw 'Choose one media file up to 4 MiB'
        }
        $filename = $item.FullName.Replace(',',',,')
        $mediaArgs = @("-fw_cfg","name=opt/deviltalk/media,file=$filename")
    }
    $launch = @($nic) + @($reset) + @($sound) + @($mediaArgs) + @(
        "-fw_cfg","name=opt/deviltalk/apps,file=target/devil-store.cat","-machine",$machine,
        "-vga","std","-cpu","max","-smp","1","-serial","file:serial.log",
        "-drive","format=raw,if=ide,index=0,snapshot=on,file=$boot",
        "-drive","format=raw,if=ide,index=1,file=deviltalk-notes.img",
        "-drive","format=raw,if=ide,index=2,file=$shared",
        "-drive","format=raw,if=ide,index=3,file=deviltalk-homes.img")
    if ($Dfir) {
        $inputImage = Get-Item -LiteralPath $Dfir -ErrorAction Stop
        if (!($inputImage -is [IO.FileInfo])) { throw 'Select a regular image' }
        $options = @()
        if ($DfirRaw) { $options += "--raw" }
        if ($DfirPartition) { $options += @("--partition","$DfirPartition") }
        if ($DfirFatId -or $DfirRuns -or $DfirHash) {
            if (!$DfirFatId -or !$DfirRuns -or !$DfirHash) { throw 'Specify candidate ID, runs and original SHA-256' }
            $options += @("--fat-id",$DfirFatId,"--fat-runs",$DfirRuns,"--file-hash",$DfirHash)
        }
        & python .\dfir_bridge.py $inputImage.FullName @options --launch @launch
    } else {
        & qemu-system-x86_64 @launch
    }
    if ($LASTEXITCODE) { throw "QEMU exited with code $LASTEXITCODE" }
} finally { Pop-Location }

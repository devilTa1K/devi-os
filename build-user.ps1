# Builds the DevilTalk user programs (the separate crate in user\hello).
# Run this before cargo run. Outputs: hello.bin and badwrite.bin (flat binaries)
# and hello_seg.elf (an ELF with separate code, constant and data segments).
$root = $PSScriptRoot
$crate = Join-Path $root "user\hello"
$target = Join-Path $root "x86_64-deviltalk.json"
$built = Join-Path $crate "target\x86_64-deviltalk\release\hello"

Push-Location $root
$sysroot = (rustc --print sysroot).Trim()
Pop-Location
$bin = Join-Path $sysroot "lib\rustlib\x86_64-pc-windows-msvc\bin"
$objcopy = Join-Path $bin "llvm-objcopy.exe"
$nm = Join-Path $bin "llvm-nm.exe"
$readobj = Join-Path $bin "llvm-readobj.exe"
if (-not (Test-Path $objcopy)) {
    Write-Host "llvm-objcopy.exe not found in $bin"
    Write-Host "Try: rustup component add llvm-tools-preview"
    throw "LLVM tools required"
}

function Build-One($name, $features, $ldName, $makeBin) {
    $ld = Join-Path $crate $ldName
    $env:RUSTFLAGS = "-C relocation-model=pic -C link-arg=-T$ld"
    $cargoArgs = @("build", "--release", "-Z", "build-std=core,compiler_builtins", "-Z", "build-std-features=compiler-builtins-mem", "-Z", "json-target-spec", "--target", $target)
    if ($features) { $cargoArgs += @("--features", $features) }
    Push-Location $crate
    & cargo @cargoArgs
    $code = $LASTEXITCODE
    Pop-Location
    Remove-Item Env:RUSTFLAGS -ErrorAction SilentlyContinue
    if ($code -ne 0) {
        Write-Host "BUILD FAILED for $name (cargo exit code $code)"
        return $false
    }
    $elf = Join-Path $crate "$name.elf"
    Copy-Item $built $elf -Force
    $nmOut = & $nm $elf | Select-String " _start$"
    Write-Host ("_start: " + $nmOut)
    if ($makeBin) {
        $out = Join-Path $crate "$name.bin"
        & $objcopy -O binary $elf $out
        if ($LASTEXITCODE -ne 0) { return $false }
        $len = (Get-Item $out).Length
        Write-Host "$name.bin: $len bytes (limit 4096)"
        if ($len -eq 0 -or $len -gt 4096) {
            Write-Host "PROBLEM: $name.bin has an unusable size"
            return $false
        }
    } else {
        $len = (Get-Item $elf).Length
        Write-Host "$name.elf: $len bytes"
        & $readobj --program-headers $elf | Select-String "Type:|Flags|VirtualAddress:|FileSize:|MemSize:" | Out-Host
    }
    return $true
}

$ok1 = Build-One "hello" $null "link.ld" $true
$ok2 = Build-One "badwrite" "bad" "link.ld" $true
$ok3 = Build-One "hello_seg" $null "link-elf.ld" $false
$ok4 = Build-One "data" "data" "link-elf.ld" $false
$ok5 = Build-One "rotest" "rotest" "link-elf.ld" $false
$ok6 = Build-One "nxtest" "nxtest" "link-elf.ld" $false
$ok7 = Build-One "exittest" "exittest" "link-elf.ld" $false
$ok8 = Build-One "echo" "echo" "link-elf.ld" $false
$ok9 = Build-One "snoop" "snoop" "link-elf.ld" $false
$ok10 = Build-One "calc" "calc" "link-elf.ld" $false
$ok11 = Build-One "notes" "notes" "link-elf.ld" $false
$ok12 = Build-One "send" "send" "link-elf.ld" $false
$ok13 = Build-One "recv" "recv" "link-elf.ld" $false
$ok14 = Build-One "review" "review" "link-elf.ld" $false
$ok15 = Build-One "view" "view" "link-elf.ld" $false
if ($ok15 -eq $true -and $ok1 -eq $true -and $ok2 -eq $true -and $ok3 -eq $true -and $ok4 -eq $true -and $ok5 -eq $true -and $ok6 -eq $true -and $ok7 -eq $true -and $ok8 -eq $true -and $ok9 -eq $true -and $ok10 -eq $true -and $ok11 -eq $true -and $ok12 -eq $true -and $ok13 -eq $true -and $ok14 -eq $true) {
    Write-Host "All fifteen programs built."
} else {
    throw "User build failed. Do not boot stale binaries."
}










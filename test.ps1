dotnet tool install --global SharpFuzz.CommandLine

dotnet publish tests/Library.Fuzz -c release -o out
sharpfuzz out/Library.dll

function Get-SharedMemorySegments {
    if (-not $IsLinux) {
        return
    }

    ipcs -m | Where-Object { $_ -match '^0x' } | ForEach-Object {
        $fields = -split $_
        [pscustomobject]@{ Id = $fields[1]; Attached = [int]$fields[5] }
    }
}

mkdir corpus
$outputPath = "output.txt"
$segmentsBefore = @(Get-SharedMemorySegments | ForEach-Object Id)

.\libfuzzer-dotnet --target_path=dotnet --target_arg=out/Library.Fuzz.dll corpus 2>&1 `
| Tee-Object -FilePath $outputPath

$output = Get-Content -Path $outputPath -Raw
$crasher = "Cooking MC's"
$exception = "Like a pound of bacon"

if (-not $output.Contains($crasher)) {
    Write-Error "Crasher is missing from the libFuzzer output"
    exit 1
}

if (-not $output.Contains($exception)) {
    Write-Error "Exception is missing from the libFuzzer output"
    exit 1
}

# The .NET process can outlive libfuzzer-dotnet for a moment,
# so wait until it detaches before looking for leaked segments.
$deadline = (Get-Date).AddSeconds(10)

do {
    $segments = @(Get-SharedMemorySegments | Where-Object { $segmentsBefore -notcontains $_.Id })
    $attached = @($segments | Where-Object { $_.Attached -gt 0 })
    Start-Sleep -Milliseconds 100
} while ($attached.Count -gt 0 -and (Get-Date) -lt $deadline)

if ($segments.Count -gt 0) {
    Write-Error "Shared memory segment leaked after the crash: $($segments.Id -join ', ')"
    exit 1
}

Write-Host "$crasher $($exception.ToLower())"
exit 0

$ErrorActionPreference = 'Stop'

$projectRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..\..')).Path
$secretFile = Join-Path $projectRoot '.clarix-secrets\admin-token.dpapi'
Add-Type -AssemblyName System.Net.Http

if (-not (Test-Path -LiteralPath $secretFile -PathType Leaf)) {
    throw 'The DPAPI admin token file was not found. Start Clarix with run-clarix.ps1 first.'
}

$secureToken = ConvertTo-SecureString (Get-Content -LiteralPath $secretFile -Raw).Trim()
$pointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secureToken)
$client = $null
try {
    $token = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($pointer)
    $client = [System.Net.Http.HttpClient]::new()
    $client.Timeout = [TimeSpan]::FromSeconds(30)
    $client.DefaultRequestHeaders.Authorization = [System.Net.Http.Headers.AuthenticationHeaderValue]::new('Bearer', $token)

    $samples = @(
        @{ Name = 'company-faq.txt'; Classification = 'PUBLIC' },
        @{ Name = 'internal-policy-note.txt'; Classification = 'INTERNAL' },
        @{ Name = 'confidential-salary-review.txt'; Classification = 'CONFIDENTIAL' }
    )
    foreach ($sample in $samples) {
        $path = Join-Path $PSScriptRoot $sample.Name
        $form = [System.Net.Http.MultipartFormDataContent]::new()
        $fileContent = [System.Net.Http.ByteArrayContent]::new([IO.File]::ReadAllBytes($path))
        $form.Add($fileContent, 'file', $sample.Name)
        $form.Add([System.Net.Http.StringContent]::new($sample.Classification), 'classification')
        $response = $null
        try {
            $response = $client.PostAsync('http://127.0.0.1:8000/api/rag/ingest', $form).GetAwaiter().GetResult()
            if (-not $response.IsSuccessStatusCode) {
                throw "Upload failed for $($sample.Name) (HTTP $([int]$response.StatusCode)). Check the running demo backend and sign-in role."
            }
            Write-Host "Uploaded $($sample.Name) as $($sample.Classification)."
        }
        catch {
            if ($_.Exception.Message -like 'Upload failed for *') { throw }
            throw "Upload failed for $($sample.Name). Check that the demo backend is running and reachable."
        }
        finally {
            if ($response) { $response.Dispose() }
            $form.Dispose()
        }
    }
}
finally {
    if ($client) { $client.Dispose() }
    if ($pointer -ne [IntPtr]::Zero) { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($pointer) }
    $token = $null
    $secureToken.Dispose()
}

# Make the HTTPS certificate for phone access at home. Uses only built-in Windows tools.
#
#   .\scripts\make_certificate.ps1                     (for the HOST in .env)
#   .\scripts\make_certificate.ps1 -IpAddress 192.168.1.20
#
# Writes data\tls\cert.pem and data\tls\key.pem (data\ is never committed). The certificate is
# self-signed and valid for this PC's LAN address, 127.0.0.1 and localhost, for 2 years. Run it again
# when the PC's address changes; phones then show the certificate warning once more.
# The certificate is created in your Windows certificate store only long enough to export it, then removed.
# Changes nothing else: no firewall, no trusted certificates, no network settings.

param([string]$IpAddress)

$ErrorActionPreference = "Stop"
. "$PSScriptRoot\common.ps1"

if (-not $IpAddress) {
    $envFile = Join-Path $RepoRoot ".env"
    if (Test-Path -LiteralPath $envFile) {
        $line = Get-Content -LiteralPath $envFile | Where-Object { $_ -match '^\s*HOST\s*=' } | Select-Object -Last 1
        if ($line) { $IpAddress = ($line -split "=", 2)[1].Trim().Trim('"').Trim("'") }
    }
}

# Only a private IPv4 address of a home network (or 127.0.0.1) may go into the certificate.
$parsed = $null
if (-not $IpAddress -or -not [System.Net.IPAddress]::TryParse($IpAddress, [ref]$parsed) -or
        $parsed.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork) {
    Write-Fail "Give this PC's LAN address, for example:  .\scripts\make_certificate.ps1 -IpAddress 192.168.1.20"
    Write-Host "Find it with:  Get-NetIPAddress -AddressFamily IPv4 -InterfaceAlias Wi-Fi"
    exit 1
}
$b = $parsed.GetAddressBytes()
$private = $b[0] -eq 10 -or ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) -or ($b[0] -eq 192 -and $b[1] -eq 168) -or $b[0] -eq 127
if (-not $private) {
    Write-Fail "$IpAddress is not a private home-network address (10.x, 172.16-31.x, 192.168.x)."
    exit 1
}
$ip = $parsed.ToString()

$names = "IPAddress=$ip"
if ($ip -ne "127.0.0.1") { $names += "&IPAddress=127.0.0.1" }
$names += "&DNS=localhost"

$tlsDir = Join-Path $RepoRoot "data\tls"
New-Item -ItemType Directory -Force -Path $tlsDir | Out-Null

$cert = New-SelfSignedCertificate -Subject "CN=Home Network Sentinel" -FriendlyName "Home Network Sentinel" `
    -TextExtension @("2.5.29.17={text}$names") -KeyAlgorithm RSA -KeyLength 2048 -HashAlgorithm SHA256 `
    -KeyExportPolicy Exportable -NotAfter (Get-Date).AddDays(730) -CertStoreLocation "Cert:\CurrentUser\My"
try {
    $rsa = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($cert)
    $keyBytes = $rsa.Key.Export([System.Security.Cryptography.CngKeyBlobFormat]::Pkcs8PrivateBlob)
    $keyPem = "-----BEGIN PRIVATE KEY-----`n" + [Convert]::ToBase64String($keyBytes, "InsertLineBreaks") + "`n-----END PRIVATE KEY-----`n"
    $certPem = "-----BEGIN CERTIFICATE-----`n" + [Convert]::ToBase64String($cert.RawData, "InsertLineBreaks") + "`n-----END CERTIFICATE-----`n"
    [IO.File]::WriteAllText((Join-Path $tlsDir "key.pem"), $keyPem)
    [IO.File]::WriteAllText((Join-Path $tlsDir "cert.pem"), $certPem)
    $fingerprint = ($cert.GetCertHashString([System.Security.Cryptography.HashAlgorithmName]::SHA256) -replace '(..)(?!$)', '$1:')
} finally {
    Remove-Item -LiteralPath "Cert:\CurrentUser\My\$($cert.Thumbprint)" -DeleteKey
}

Write-Ok "Certificate for $ip saved in data\tls (valid until $($cert.NotAfter.ToString('yyyy-MM-dd')))"
Write-Host "SHA-256 fingerprint (phones can show this to confirm it is yours):"
Write-Host "  $fingerprint"
Write-Host ""
Write-Host "Next: in .env set HTTPS=true (and for phones HOST=$ip, ALLOW_LAN_ACCESS=true), then"
Write-Host "  .\scripts\stop.ps1; .\scripts\start.ps1"
Write-Host "Keep data\tls\key.pem private: never send or commit it."
exit 0

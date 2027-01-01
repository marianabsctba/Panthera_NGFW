<#
.SYNOPSIS
    Conta ao Panthera NGFW quem entrou em cada computador do domínio.
.DESCRIPTION
    Roda no controlador de domínio. Lê os eventos 4768 e 4624 do registro de segurança e envia usuário, endereço e hora ao firewall.
    Não lê nem envia senha. Instale em todos os controladores de domínio.
.EXAMPLE
    .\Panthera-Login.ps1 -Instalar -Firewall https://192.168.1.1 -Chave CHAVE -Impressao AA:BB:...
.EXAMPLE
    .\Panthera-Login.ps1 -Remover
#>
[CmdletBinding()]
param(
    [string[]]$Firewall,
    [string]$Chave,
    [System.Security.SecureString]$Segredo,
    [string]$Impressao = '',
    [switch]$Instalar,
    [switch]$Remover
)

$ErrorActionPreference = 'Stop'
$Pasta = Join-Path $env:ProgramData 'Panthera'
$Ajustes = Join-Path $Pasta 'login.json'
$Posicao = Join-Path $Pasta 'posicao.txt'
$Tarefa = 'Panthera Login'

function ConvertFrom-EventoDeLogin {
    # Um evento do registro de segurança vira usuário, endereço e hora. O que não serve vira nada.
    param([xml]$Xml)
    $d = @{}
    foreach ($n in $Xml.Event.EventData.Data) { $d[$n.Name] = [string]$n.'#text' }
    $id = [int]$Xml.Event.System.SelectSingleNode('*[local-name()="EventID"]').InnerText
    if ($id -eq 4768 -and $d['Status'] -ne '0x0') { return }
    if ($id -eq 4624 -and $d['LogonType'] -notin '3', '7', '10', '11') { return }
    if ($id -notin 4768, 4624) { return }
    $ip = $d['IpAddress'] -replace '^::ffff:', ''
    if (-not $ip -or $ip -in '-', '::1', '127.0.0.1') { return }
    $usuario = $d['TargetUserName']
    if (-not $usuario -or $usuario.EndsWith('$') -or $d['TargetDomainName'] -in 'NT AUTHORITY', 'Window Manager', 'Font Driver Host' -or $d['TargetUserSid'] -eq 'S-1-5-7') { return }
    $hora = [datetimeoffset]::Parse($Xml.Event.System.TimeCreated.SystemTime, [cultureinfo]::InvariantCulture)
    [pscustomobject]@{ usuario = $usuario; ip = $ip; quando = [math]::Round($hora.ToUnixTimeMilliseconds() / 1000, 3); tipo = 'entrou' }
}

function Select-UltimoLogin {
    # Muitos eventos repetem a mesma pessoa no mesmo endereço: basta o mais novo.
    param([object[]]$Lista)
    $ultimo = @{}
    foreach ($e in $Lista) { if ($e -and (-not $ultimo[$e.ip] -or $ultimo[$e.ip].quando -le $e.quando)) { $ultimo[$e.ip] = $e } }
    @($ultimo.Values)
}

function Initialize-Conexao {
    param([string]$Impressao)
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor 12288
    if (-not ('PantheraCertificado' -as [type])) {
        Add-Type -TypeDefinition @'
using System.Net;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
public static class PantheraCertificado {
    public static string Esperado = "";
    public static bool Conferir(object o, X509Certificate c, X509Chain k, SslPolicyErrors e) {
        if (Esperado == "") return e == SslPolicyErrors.None;
        using (SHA256 h = SHA256.Create())
            return System.BitConverter.ToString(h.ComputeHash(c.GetRawCertData())).Replace("-", "") == Esperado;
    }
    public static void Ligar() { ServicePointManager.ServerCertificateValidationCallback = Conferir; }
}
'@
    }
    [PantheraCertificado]::Esperado = ($Impressao -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()
    [PantheraCertificado]::Ligar()
}

function Send-Login {
    param([string]$Url, [string]$Chave, [string]$Segredo, [object[]]$Eventos)
    $corpo = [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -Compress -Depth 4 -InputObject @{ eventos = @($Eventos) }))
    $credencial = [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes("${Chave}:${Segredo}"))
    $r = Invoke-RestMethod -Method Post -Uri ($Url.TrimEnd('/') + '/api/panthera/presenca/registrar') -Body $corpo -ContentType 'application/json' -Headers @{ Authorization = "Basic $credencial" } -TimeoutSec 20 -UseBasicParsing
    if (-not $r.ok) { throw "O firewall recusou: $($r.mensagem)" }
    $r
}

function Read-Logins {
    # Eventos depois do último já enviado. Na primeira vez, as últimas dez horas.
    param([long]$Desde)
    $quando = if ($Desde -gt 0) { "EventRecordID > $Desde" } else { 'TimeCreated[timediff(@SystemTime) <= 36000000]' }
    try { Get-WinEvent -LogName Security -FilterXPath "*[System[(EventID=4768 or EventID=4624) and $quando]]" -Oldest -MaxEvents 5000 }
    catch { if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw } }
}

function Start-Coletor {
    Add-Type -AssemblyName System.Security
    $a = Get-Content $Ajustes -Raw -Encoding UTF8 | ConvertFrom-Json
    $segredo = [Text.Encoding]::UTF8.GetString([Security.Cryptography.ProtectedData]::Unprotect([Convert]::FromBase64String($a.segredo), $null, 'LocalMachine'))
    Initialize-Conexao $a.impressao
    $desde = if (Test-Path $Posicao) { [long](Get-Content $Posicao) } else { 0 }
    $pausa = 5
    while ($true) {
        try {
            $brutos = @(Read-Logins $desde)
            if ($brutos.Count) {
                $eventos = @(Select-UltimoLogin @($brutos | ForEach-Object { ConvertFrom-EventoDeLogin ([xml]$_.ToXml()) }))
                # em um par, os dois firewalls recebem; basta um aceitar para seguir
                $aceitos = 0; $erro = $null
                if ($eventos.Count) { foreach ($f in $a.firewall) { try { $null = Send-Login $f $a.chave $segredo $eventos; $aceitos++ } catch { $erro = $_ } } }
                if ($eventos.Count -and -not $aceitos) { throw $erro }
                $desde = $brutos[-1].RecordId
                Set-Content $Posicao $desde
            }
            $pausa = 5
        } catch {
            Set-Content (Join-Path $Pasta 'ultimo-erro.txt') "$(Get-Date -Format s) $($_.Exception.Message)" -Encoding UTF8
            $pausa = [math]::Min(300, $pausa * 2)
        }
        Start-Sleep -Seconds $pausa
    }
}

function Install-Coletor {
    if (-not $Firewall -or -not $Chave) { throw 'Informe -Firewall e -Chave.' }
    foreach ($f in $Firewall) { if ($f -notmatch '^https://') { throw 'O endereço do firewall precisa começar com https://' } }
    if (-not $Segredo) { $script:Segredo = Read-Host 'Segredo da chave de API' -AsSecureString }
    Add-Type -AssemblyName System.Security
    $claro = (New-Object Net.NetworkCredential('', $Segredo)).Password
    Initialize-Conexao $Impressao
    foreach ($f in $Firewall) { $null = Send-Login $f $Chave $claro @(); Write-Host "Conectado a $f" }
    New-Item -ItemType Directory -Force $Pasta | Out-Null
    # só o sistema e os administradores leem a pasta
    & icacls.exe $Pasta /inheritance:r /grant '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
    $cifrado = [Convert]::ToBase64String([Security.Cryptography.ProtectedData]::Protect([Text.Encoding]::UTF8.GetBytes($claro), $null, 'LocalMachine'))
    @{ firewall = @($Firewall); chave = $Chave; segredo = $cifrado; impressao = $Impressao } | ConvertTo-Json | Set-Content $Ajustes -Encoding UTF8
    $copia = Join-Path $Pasta 'Panthera-Login.ps1'
    if ($PSCommandPath -ne $copia) { Copy-Item $PSCommandPath $copia -Force }
    $acao = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$copia`""
    $opcoes = New-ScheduledTaskSettingsSet -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([timespan]::Zero) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    Register-ScheduledTask -TaskName $Tarefa -Action $acao -Trigger (New-ScheduledTaskTrigger -AtStartup) -Settings $opcoes -Principal (New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest) -Force | Out-Null
    Start-ScheduledTask $Tarefa
    Write-Host 'Instalado. Confira os logins em Panthera, Ajustes, Login do Windows.'
}

if ($MyInvocation.InvocationName -eq '.') { return }
if ($Remover) {
    Unregister-ScheduledTask -TaskName $Tarefa -Confirm:$false -ErrorAction SilentlyContinue
    Remove-Item $Pasta -Recurse -Force -ErrorAction SilentlyContinue
    Write-Host 'Removido.'
} elseif ($Instalar) { Install-Coletor } else { Start-Coletor }

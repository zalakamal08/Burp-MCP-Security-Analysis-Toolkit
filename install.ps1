#Requires -Version 5.1
<#
.SYNOPSIS
    Installs dependencies and configures OpenCode for the Burp MCP Toolkit on Windows.
#>

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
function Write-Info($msg)    { Write-Host "[i] $msg" -ForegroundColor Cyan }
function Write-Success($msg) { Write-Host "[+] $msg" -ForegroundColor Green }
function Write-Warn($msg)    { Write-Host "[!] $msg" -ForegroundColor Yellow }
function Write-ErrorMsg($msg){ Write-Host "[-] $msg" -ForegroundColor Red }

function Test-CommandExists($cmd) {
    return [bool](Get-Command $cmd -ErrorAction SilentlyContinue)
}

function Invoke-Winget($id, $name) {
    Write-Info "Installing $name via winget..."
    $process = Start-Process -FilePath "winget" -ArgumentList "install --id `"$id`" --exact --accept-package-agreements --accept-source-agreements --disable-interactivity" -Wait -PassThru -NoNewWindow
    if ($process.ExitCode -ne 0 -and $process.ExitCode -ne -1978335189) {
        Write-ErrorMsg "Failed to install $name. You may need to install it manually."
    } else {
        Write-Success "$name installed successfully."
    }
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
function Main {
    Write-Host ""
    Write-Host "============================================================" -ForegroundColor Cyan
    Write-Host "      Burp MCP Toolkit Installer (OpenCode Edition)         " -ForegroundColor Cyan
    Write-Host "============================================================" -ForegroundColor Cyan
    Write-Host ""


    # 1. Check/Install Node.js
    if (Test-CommandExists "node" -and Test-CommandExists "npm") {
        Write-Success "Node.js already installed: $(node -v)"
    } else {
        Write-Warn "Node.js not found. Installing..."
        Invoke-Winget "OpenJS.NodeJS" "Node.js"
        
        # Refresh PATH for current session
        $env:PATH = [System.Environment]::GetEnvironmentVariable("PATH", "Machine") + ";" + [System.Environment]::GetEnvironmentVariable("PATH", "User")
    }

    # 2. Check/Install OpenCode CLI
    if (Test-CommandExists "opencode") {
        $ver = opencode --version 2>$null
        Write-Success "OpenCode CLI already installed: $ver"
    } else {
        Write-Info "Installing OpenCode CLI via npm..."
        $process = Start-Process -FilePath "npm" -ArgumentList "install -g opencode-ai" -Wait -PassThru -NoNewWindow
        if ($process.ExitCode -ne 0) {
            Write-ErrorMsg "Failed to install OpenCode CLI. Try running PowerShell as Administrator."
        } else {
            Write-Success "OpenCode CLI installed."
            
            # Ensure npm global is in path
            $npmGlobal = npm config get prefix
            if ($env:PATH -notlike "*$npmGlobal*") {
                $env:PATH += ";$npmGlobal"
            }
        }
    }

    # 3. Locate or Install Java
    $javaPath = $null
    $candidates = @(
        "$env:ProgramFiles\BurpSuiteCommunity\jre\bin\java.exe",
        "$env:ProgramFiles\BurpSuitePro\jre\bin\java.exe",
        "$env:CommonProgramFiles\Oracle\Java\javapath\java.exe"
    )
    
    foreach ($p in $candidates) {
        if (Test-Path $p) { $javaPath = $p; break }
    }

    if (-not $javaPath) {
        $javaBin = Get-Command java -ErrorAction SilentlyContinue
        if ($javaBin) { $javaPath = $javaBin.Source }
    }

    if (-not $javaPath) {
        Write-Warn "Java not found. Installing Eclipse Temurin JDK 17..."
        Invoke-Winget "EclipseAdoptium.Temurin.17.JDK" "Eclipse Temurin JDK 17"
        
        $env:PATH = [System.Environment]::GetEnvironmentVariable("PATH", "Machine") + ";" + [System.Environment]::GetEnvironmentVariable("PATH", "User")
        $javaBin = Get-Command java -ErrorAction SilentlyContinue
        if ($javaBin) { $javaPath = $javaBin.Source }
    }

    if ($javaPath) {
        Write-Success "Found Java: $javaPath"
    } else {
        Write-Warn "Java installation could not be verified automatically. Setting placeholder in config."
        $javaPath = "java"
    }

    # 4. Check for MCP Proxy JAR
    $mcpDir = Join-Path $env:USERPROFILE ".burp-mcp-extension"
    if (-not (Test-Path $mcpDir)) {
        New-Item -ItemType Directory -Path $mcpDir -Force | Out-Null
    }

    $mcpJar = Join-Path $mcpDir "mcp-proxy.jar"
    $localJar = Join-Path $PSScriptRoot "mcp-proxy.jar"

    if (Test-Path $localJar) {
        Write-Info "Found mcp-proxy.jar in current directory. Moving to $mcpDir..."
        Move-Item -Path $localJar -Destination $mcpJar -Force
        Write-Success "Successfully moved mcp-proxy.jar to: $mcpJar"
    } elseif (-not (Test-Path $mcpJar)) {
        Write-Warn "mcp-proxy.jar not found."
        Write-Warn "You MUST export the proxy JAR from Burp Suite and save it exactly to: $mcpJar"
    } else {
        Write-Success "Found mcp-proxy.jar at: $mcpJar"
    }

    # 5. Configure OpenCode
    $openCodeConfigDir = Join-Path $env:USERPROFILE ".config\opencode"
    if (-not (Test-Path $openCodeConfigDir)) {
        New-Item -ItemType Directory -Path $openCodeConfigDir -Force | Out-Null
    }
    
    $openCodeConfig = Join-Path $openCodeConfigDir "opencode.json"
    
    # Backup existing config safely
    if (Test-Path $openCodeConfig) {
        Copy-Item $openCodeConfig "$openCodeConfig.bak" -Force
        Write-Info "Backed up your existing opencode.json to $openCodeConfig.bak"
    }

    # Convert paths to use forward slashes (required for JSON/Java)
    $javaPathJson = $javaPath -replace '\\', '/'
    $mcpJarJson   = $mcpJar   -replace '\\', '/'

    # Build the exact STDIO JSON config for OpenCode
    $mcpConfig = @{
        "`$schema" = "https://opencode.ai/config.json"
        mcp = @{
            burp = @{
                type    = "local"
                command = @(
                    $javaPathJson,
                    "-jar",
                    $mcpJarJson,
                    "--sse-url",
                    "http://127.0.0.1:9876"
                )
                enabled = $true
            }
        }
    }

    # Save to file
    $mcpConfig | ConvertTo-Json -Depth 5 | Set-Content -Path $openCodeConfig -Encoding UTF8
    Write-Success "OpenCode MCP connection configured at: $openCodeConfig"

    # 6. Summary
    Write-Host ""
    Write-Host "============================================================" -ForegroundColor Green
    Write-Host "             Installation Complete!                         " -ForegroundColor Green
    Write-Host "============================================================" -ForegroundColor Green
    Write-Host ""
    Write-Host "Next Steps:" -ForegroundColor Cyan
    if (-not (Test-Path $mcpJar)) {
        Write-Host "  1. If you haven't already, export the proxy JAR from Burp Suite"
        Write-Host "     and save it to: $mcpJar"
    } else {
        Write-Host "  1. Proxy JAR is already installed"
    }
    Write-Host "  2. Run 'opencode' in your terminal and type /connect to link your AI provider"
    Write-Host "  3. Copy templates\scope-template.yaml to scope.yaml and edit it"
    Write-Host "  4. Start testing: cd to this directory and run 'opencode'"
    Write-Host ""
}

try {
    Main
} catch {
    Write-ErrorMsg "An error occurred during installation: $_"
    exit 1
}

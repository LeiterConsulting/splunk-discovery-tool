# Universal Installer for Splunk Discovery Tool
# PowerShell version for Windows
# Version: 4.0.0-RC1

param(
    [Parameter(Position=0)]
    [string]$Command = "",
    
    [switch]$Help,
    [switch]$Start,
    [switch]$Stop,
    [switch]$Restart,
    [switch]$Status,
    [switch]$Uninstall,
    [switch]$ForceYes,
    [switch]$PublicOnly
)

# Check PowerShell version (must be compatible with PS 5.1 syntax)
$psVersion = $PSVersionTable.PSVersion.Major
if ($psVersion -lt 7) {
    Write-Host ""
    Write-Host "ERROR: PowerShell 7+ is required" -ForegroundColor Red
    Write-Host ""
    $versionString = "$($PSVersionTable.PSVersion.Major).$($PSVersionTable.PSVersion.Minor)"
    Write-Host "You are running PowerShell $versionString" -ForegroundColor Yellow
    Write-Host ""
    Write-Host "Please install PowerShell 7+ using one of these methods:" -ForegroundColor Cyan
    Write-Host ""
    Write-Host "  Option 1 - Install via winget (recommended):" -ForegroundColor White
    Write-Host "    winget install Microsoft.PowerShell" -ForegroundColor Gray
    Write-Host ""
    Write-Host "  Option 2 - Install via MSI:" -ForegroundColor White
    Write-Host "    Download from: https://github.com/PowerShell/PowerShell/releases" -ForegroundColor Gray
    Write-Host ""
    Write-Host "  Option 3 - Use install.sh with Git Bash (if Git for Windows is installed):" -ForegroundColor White
    Write-Host "    Open Git Bash and run: chmod +x install.sh && ./install.sh" -ForegroundColor Gray
    Write-Host ""
    Write-Host "After installing PowerShell 7+, run this script with:" -ForegroundColor Cyan
    Write-Host "    pwsh .\install.ps1 -Start" -ForegroundColor Gray
    Write-Host ""
    exit 1
}

# Check for Python immediately
if (-not (Get-Command python -ErrorAction SilentlyContinue)) {
    Write-Host ""
    Write-Host "ERROR: Python 3.11+ is required but not found" -ForegroundColor Red
    Write-Host ""
    Write-Host "Please install Python 3.11+ using one of these methods:" -ForegroundColor Cyan
    Write-Host ""
    Write-Host "  Option 1 - Install via Microsoft Store (easiest):" -ForegroundColor White
    Write-Host "    1. Open Microsoft Store" -ForegroundColor Gray
    Write-Host "    2. Search for 'Python 3.13' or 'Python 3.12'" -ForegroundColor Gray
    Write-Host "    3. Click Install" -ForegroundColor Gray
    Write-Host ""
    Write-Host "  Option 2 - Install via winget:" -ForegroundColor White
    Write-Host "    winget install Python.Python.3.13" -ForegroundColor Gray
    Write-Host ""
    Write-Host "  Option 3 - Download installer:" -ForegroundColor White
    Write-Host "    https://www.python.org/downloads/" -ForegroundColor Gray
    Write-Host "    (Make sure to check 'Add Python to PATH' during installation)" -ForegroundColor Gray
    Write-Host ""
    Write-Host "After installing Python, close and reopen this terminal, then run:" -ForegroundColor Yellow
    Write-Host "    pwsh .\install.ps1 -Start" -ForegroundColor Gray
    Write-Host ""
    exit 1
}

# Version and metadata
$VERSION = "4.0.0-RC1"
$APP_NAME = "Splunk Discovery Tool"
$APP_SHORT = "Splunk Discovery Tool"
$INSTALL_DIR = $PSScriptRoot
$MANIFEST_FILE = Join-Path $INSTALL_DIR ".install_manifest.json"
$PID_FILE = Join-Path $INSTALL_DIR ".dt4sms.pid"
$VENV_DIR = Join-Path $INSTALL_DIR ".venv"
$venvPython = Join-Path $VENV_DIR "Scripts\python.exe"
$LOG_FILE = Join-Path $INSTALL_DIR "dt4sms.log"
$ERR_LOG_FILE = Join-Path $INSTALL_DIR "dt4sms.err.log"
$REQUIREMENTS_FILE = Join-Path $INSTALL_DIR "requirements.txt"
$DEFAULT_PORT = "8003"
$PYPI_INDEX_URL = "https://pypi.org/simple"

# Colors
$ColorGreen = "Green"
$ColorYellow = "Yellow"
$ColorRed = "Red"
$ColorBlue = "Cyan"

# Print colored message
function Write-ColorMsg {
    param([string]$Color, [string]$Message)
    Write-Host $Message -ForegroundColor $Color
}

# Run pip install command with fallback to public PyPI when custom index is unreachable
function Invoke-PipInstallWithFallback {
    param(
        [string]$Description,
        [string[]]$InstallArgs
    )

    if ($PublicOnly) {
        Write-ColorMsg $ColorBlue "Using public PyPI only (-PublicOnly enabled)..."
        $publicOnlyArgs = @("-m", "pip", "install") + $InstallArgs + @("--disable-pip-version-check", "--retries", "2", "--timeout", "20", "--index-url", $PYPI_INDEX_URL, "--no-cache-dir")
        & $venvPython @publicOnlyArgs
        if ($LASTEXITCODE -eq 0) {
            return
        }

        Write-ColorMsg $ColorRed "✗ $Description failed while using public PyPI only."
        exit 1
    }

    $baseArgs = @("-m", "pip", "install") + $InstallArgs + @("--disable-pip-version-check", "--retries", "2", "--timeout", "20")
    & $venvPython @baseArgs
    if ($LASTEXITCODE -eq 0) {
        return
    }

    Write-ColorMsg $ColorYellow "⚠ $Description failed with current pip index. Retrying with public PyPI..."

    $fallbackArgs = @("-m", "pip", "install") + $InstallArgs + @("--disable-pip-version-check", "--retries", "2", "--timeout", "20", "--index-url", $PYPI_INDEX_URL, "--no-cache-dir")
    & $venvPython @fallbackArgs
    if ($LASTEXITCODE -eq 0) {
        return
    }

    Write-ColorMsg $ColorRed "✗ $Description failed. If a private pip index is configured, verify it is reachable or set PIP_INDEX_URL=https://pypi.org/simple and retry."
    exit 1
}

# Show help
function Show-Help {
    Write-ColorMsg $ColorGreen "$APP_NAME v$VERSION"
    Write-Host ""
    Write-ColorMsg $ColorBlue "USAGE:"
    Write-Host "    .\install.ps1 [OPTIONS]"
    Write-Host ""
    Write-ColorMsg $ColorBlue "OPTIONS:"
    Write-Host "    (no arguments)    Install dependencies and start service"
    Write-Host "    -Help             Show this help message"
    Write-Host "    -PublicOnly       Use only public PyPI (skip configured private indexes)"
    Write-Host "    -Start            Start the service"
    Write-Host "    -Stop             Stop the service"
    Write-Host "    -Restart          Restart the service"
    Write-Host "    -Status           Check service status"
    Write-Host "    -Uninstall        Uninstall application (prompts for confirmation)"
    Write-Host "    -ForceYes         Skip confirmation prompts (use with -Uninstall)"
    Write-Host ""
    Write-ColorMsg $ColorBlue "EXAMPLES:"
    Write-Host "    .\install.ps1                    # Install and start"
    Write-Host "    .\install.ps1 -PublicOnly        # Install via public PyPI only"
    Write-Host "    .\install.ps1 -Start -PublicOnly"
    Write-Host "    .\install.ps1 -Stop              # Stop service"
    Write-Host "    .\install.ps1 -Restart           # Restart service"
    Write-Host "    .\install.ps1 -Uninstall         # Uninstall with confirmation"
    Write-Host "    .\install.ps1 -Uninstall -ForceYes  # Uninstall without prompts"
    Write-Host ""
    Write-ColorMsg $ColorBlue "SERVICE INFO:"
    Write-Host "    Default Port: 8003"
    Write-Host "    Web Interface: http://127.0.0.1:8003/?ui=4"
    Write-Host "    Settings: Click gear icon in web UI"
    Write-Host ""
    Write-ColorMsg $ColorBlue "SUPPORT:"
    Write-Host "    GitHub: https://github.com/LeiterConsulting/splunk-discovery-tool"
    Write-Host "    Version: $VERSION"
}

# SHA-256 of requirements.txt, so a git pull that changes dependencies triggers a reinstall
function Get-RequirementsHash {
    if (-not (Test-Path $REQUIREMENTS_FILE)) {
        return ""
    }
    return (Get-FileHash -Path $REQUIREMENTS_FILE -Algorithm SHA256).Hash.ToLower()
}

# Create manifest
function New-Manifest {
    param([string]$PythonVersion, [string]$PipVersion)
    
    $manifest = @{
        version = $VERSION
        requirements_sha256 = Get-RequirementsHash
        installed_at = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
        os = "Windows"
        python = @{
            version = $PythonVersion
            location = $venvPython
        }
        pip = @{
            version = $PipVersion
        }
        dependencies = @(
            "fastapi",
            "uvicorn",
            "cryptography",
            "pyyaml",
            "aiohttp",
            "python-multipart",
            "httpx",
            "openai",
            "requests"
        )
        virtual_env = $VENV_DIR
    }
    
    $manifest | ConvertTo-Json -Depth 10 | Out-File -FilePath $MANIFEST_FILE -Encoding UTF8
    Write-ColorMsg $ColorGreen "✓ Installation manifest created"
}

# Quick version check
function Test-Installation {
    if (-not (Test-Path $MANIFEST_FILE)) {
        return $false
    }
    
    try {
        $manifest = Get-Content $MANIFEST_FILE | ConvertFrom-Json
        if ($manifest.version -eq $VERSION -and (Test-Path -LiteralPath $venvPython -PathType Leaf)) {
            $currentHash = Get-RequirementsHash
            if ($currentHash -and ($manifest.requirements_sha256 -ne $currentHash)) {
                Write-ColorMsg $ColorYellow "⚠ requirements.txt changed since the last install (for example after git pull). Updating Python packages..."
                return $false
            }
            Write-ColorMsg $ColorGreen "✓ Installation up-to-date (v$VERSION)"
            return $true
        }
    } catch {
        # Manifest doesn't exist or is corrupted - PS 5.1 compatible
        Write-Verbose "Manifest check failed" -ErrorAction SilentlyContinue
        return $false
    }
    
    return $false
}

# Install dependencies
function Install-Dependencies {
    Write-ColorMsg $ColorBlue "🔧 Installing dependencies..."
    
    # Python already checked at script start, just show version
    $pythonVersion = (python --version 2>&1) -replace "Python ", ""
    Write-ColorMsg $ColorGreen "✓ Python $pythonVersion found"
    
    # Never fall back to a global pip if installation or activation fails.
    if (-not (Test-Path -LiteralPath $venvPython -PathType Leaf)) {
        Write-ColorMsg $ColorBlue "Creating virtual environment..."
        python -m venv $VENV_DIR
        if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $venvPython -PathType Leaf)) {
            Write-ColorMsg $ColorRed "Could not create a local Python environment. No packages installed."
            exit 1
        }
    }

    # Upgrade pip
    Write-ColorMsg $ColorBlue "Upgrading pip..."
    Invoke-PipInstallWithFallback "pip upgrade" @("--upgrade", "pip", "-q")
    $pipVersion = (& $venvPython -m pip --version) -replace "pip ", "" -replace " from.*", ""
    Write-ColorMsg $ColorGreen "✓ pip $pipVersion"
    
    # Install requirements
    Write-ColorMsg $ColorBlue "Installing Python packages..."
    Invoke-PipInstallWithFallback "dependency installation" @("-q", "-r", $REQUIREMENTS_FILE)
    Write-ColorMsg $ColorGreen "✓ All dependencies installed"
    
    # Create manifest
    New-Manifest $pythonVersion $pipVersion
}

function Test-FrontendBundleSync {
    param([string]$PythonExecutable)

    $syncCheckScript = Join-Path $INSTALL_DIR "tools\check_frontend_sync.py"
    if (-not (Test-Path $syncCheckScript)) {
        return
    }

    & $PythonExecutable $syncCheckScript --quiet
    if ($LASTEXITCODE -ne 0) {
        Write-ColorMsg $ColorYellow "⚠ Frontend static assets are out of sync with src\web_app.py."
        Write-ColorMsg $ColorYellow "  The app can still start, but the shipped static frontend may be stale."
        Write-ColorMsg $ColorBlue "  Run: npm run build:frontend"
    }
}

function Get-RunningUrl {
    if (Test-Path -LiteralPath $LOG_FILE) {
        # 3.9 indented the startup banner.
        $line = Select-String -LiteralPath $LOG_FILE -Pattern '^\s*Web Interface: (http://\S+)\s*$' -ErrorAction SilentlyContinue | Select-Object -Last 1
        if ($line) { return $line.Matches[0].Groups[1].Value }
    }
}

function Test-ListenerReady {
    return (Get-RunningUrl) -and (Select-String -LiteralPath $ERR_LOG_FILE -SimpleMatch 'Uvicorn running on ' -Quiet -ErrorAction SilentlyContinue)
}

function Assert-ListenerReady {
    if (-not (Test-ListenerReady)) {
        Write-ColorMsg $ColorRed "Startup is unconfirmed. The process exists, but its logs do not show a ready web interface."
        Write-ColorMsg $ColorBlue "Check $ERR_LOG_FILE and $LOG_FILE and run .\install.ps1 -Status again."
        exit 1
    }
}

function Get-RunningPort {
    $url = Get-RunningUrl
    if ($url) { return ([uri]$url).Port }
    return $DEFAULT_PORT
}

function Show-Listener {
    $address = Select-String -LiteralPath $LOG_FILE -Pattern '^Listen address: ' -ErrorAction SilentlyContinue | Select-Object -Last 1
    if ($address) { Write-ColorMsg $ColorBlue $address.Line }
    Write-ColorMsg $ColorBlue "📡 Web interface: $(Get-RunningUrl)"
}

# First code file changed after the running service started, or $null
function Get-CodeChangedSinceStart {
    if (-not (Test-Path $PID_FILE)) {
        return $null
    }
    $startedAt = (Get-Item $PID_FILE).LastWriteTime
    $srcDir = Join-Path $INSTALL_DIR "src"
    $changed = Get-ChildItem -Path $srcDir -Recurse -File -Include *.py, *.html, *.js, *.css -ErrorAction SilentlyContinue |
        Where-Object { $_.FullName -notmatch '[\\/](__pycache__|node_modules)[\\/]' -and $_.LastWriteTime -gt $startedAt } |
        Select-Object -First 1
    if (-not $changed -and (Test-Path $REQUIREMENTS_FILE) -and ((Get-Item $REQUIREMENTS_FILE).LastWriteTime -gt $startedAt)) {
        $changed = Get-Item $REQUIREMENTS_FILE
    }
    return $changed
}

function Write-StaleCodeWarning {
    $changed = Get-CodeChangedSinceStart
    if ($changed) {
        $relative = $changed.FullName.Substring($INSTALL_DIR.Length).TrimStart('\', '/')
        Write-ColorMsg $ColorYellow "⚠ The code changed after the service started ($relative is newer)."
        Write-ColorMsg $ColorYellow "  The running service still uses the old version until it restarts."
        Write-ColorMsg $ColorBlue "  Run: .\install.ps1 -Restart"
    }
}

# A port number alone cannot identify another installation. Never print process arguments.
function Write-OtherCopies {
    param([string]$OwnProcessId, [string]$OwnPort)
    $first = [int]$DEFAULT_PORT
    $listeners = Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue |
        Where-Object { $_.LocalPort -ge $first -and $_.LocalPort -le ($first + 20) } |
        Sort-Object -Property LocalPort -Unique
    if (-not $listeners) {
        return
    }
    $header = $false
    foreach ($listener in $listeners) {
        $port = [string]$listener.LocalPort
        $procId = [string]$listener.OwningProcess
        if (($procId -eq $OwnProcessId) -or ($port -eq $OwnPort)) {
            continue
        }
        if (-not $header) {
            Write-ColorMsg $ColorYellow "⚠ Other programs are using the app's ports on this computer:"
            $header = $true
        }
        Write-ColorMsg $ColorYellow "    port ${port}: PID $procId"
    }
}

# Keep the numeric 3.9 PID file. A copied or reused PID must never target another process.
function Get-RecordedService {
    $processId = [string](Get-Content -LiteralPath $PID_FILE -Raw -ErrorAction Stop)
    $processId = $processId.Trim()
    if ($processId -match '^[1-9][0-9]{0,8}$' -and $processId -ne '1') {
        $process = Get-Process -Id $processId -ErrorAction SilentlyContinue
        if (-not $process) { return $null }
        $info = Get-CimInstance Win32_Process -Filter "ProcessId = $processId" -ErrorAction SilentlyContinue
        $recorded = (Get-Item -LiteralPath $PID_FILE -ErrorAction Stop).LastWriteTimeUtc
        $scriptPath = [regex]::Escape((Join-Path $INSTALL_DIR "src\main.py"))
        $pattern = '^(?:"[^"]+"|\S+)\s+"?' + $scriptPath + '"?$'
        if ($info.Name -eq 'python.exe' -and $info.CommandLine -match $pattern -and
            $process.StartTime -and $process.StartTime.ToUniversalTime() -le $recorded) {
            return $process
        }
    }
    Write-ColorMsg $ColorRed "Cannot verify the saved PID belongs to this installation. Check $PID_FILE before retrying."
    exit 1
}

# Start service
function Start-DT4SMSService {
    # Check if already running
    if (Test-Path $PID_FILE) {
        $process = Get-RecordedService
        if ($process) {
            $processId = $process.Id
            Assert-ListenerReady
            Write-ColorMsg $ColorYellow "⚠ Service already running (PID: $processId)"
            Show-Listener
            Write-StaleCodeWarning
            Write-OtherCopies -OwnProcessId ([string]$processId).Trim() -OwnPort (Get-RunningPort)
            return
        }
    }
    
    if ((Test-Path -LiteralPath (Join-Path $PWD.Path "config.encrypted") -PathType Leaf) -and
        -not (Test-Path -LiteralPath (Join-Path $INSTALL_DIR "config.encrypted"))) {
        Write-ColorMsg $ColorYellow "⚠ Found saved settings in $PWD, but the app now always runs from $INSTALL_DIR."
        Write-ColorMsg $ColorYellow "  This creates a separate installation. To recover existing work, back up the entire stopped installation."
        Write-ColorMsg $ColorYellow "  Include config.encrypted, .config.key, security.db and sidecars, all of output/ and .discovery-plugins/."
        Write-ColorMsg $ColorYellow "  Verify the backup and restore to a separate empty folder. Keep both installations intact."
    }
    Write-ColorMsg $ColorBlue "🚀 Starting $APP_SHORT..."
    
    # Resolve virtual environment python executable
    if (-not (Test-Path $venvPython)) {
        Write-ColorMsg $ColorRed "✗ Virtual environment python not found: $venvPython"
        Write-ColorMsg $ColorYellow "Run .\install.ps1 first to install dependencies."
        exit 1
    }

    Test-FrontendBundleSync -PythonExecutable $venvPython

    # Ensure log file exists
    if (-not (Test-Path $LOG_FILE)) {
        New-Item -Path $LOG_FILE -ItemType File -Force | Out-Null
    }
    if (-not (Test-Path $ERR_LOG_FILE)) {
        New-Item -Path $ERR_LOG_FILE -ItemType File -Force | Out-Null
    }

    # Start in background with log redirection, from the install folder: settings, keys and output are stored relative to it
    $mainScript = Join-Path $INSTALL_DIR "src\main.py"
    $env:PYTHONUNBUFFERED = "1"
    try {
        $process = Start-Process -FilePath $venvPython -ArgumentList "`"$mainScript`"" `
            -WorkingDirectory $INSTALL_DIR -WindowStyle Hidden -PassThru `
            -RedirectStandardOutput $LOG_FILE -RedirectStandardError $ERR_LOG_FILE `
            -ErrorAction Stop
    } catch {
        Write-ColorMsg $ColorRed "✗ Failed to start service process: $($_.Exception.Message)"
        Write-ColorMsg $ColorBlue "📋 Stdout log: $LOG_FILE"
        Write-ColorMsg $ColorBlue "📋 Stderr log: $ERR_LOG_FILE"
        exit 1
    }

    if (-not $process -or -not $process.Id) {
        Write-ColorMsg $ColorRed "✗ Failed to start service. Process handle was not returned."
        Write-ColorMsg $ColorBlue "📋 Stdout log: $LOG_FILE"
        Write-ColorMsg $ColorBlue "📋 Stderr log: $ERR_LOG_FILE"
        exit 1
    }
    $process.Id | Out-File -FilePath $PID_FILE -Encoding UTF8
    
    # A configured non-default port is normal. Only the app knows if it had to fall back.
    for ($i = 0; $i -lt 40; $i++) {
        if (-not (Get-Process -Id $process.Id -ErrorAction SilentlyContinue)) {
            break
        }
        if (Test-ListenerReady) {
            break
        }
        Start-Sleep -Milliseconds 500
    }
    
    # Verify it started
    if (Get-Process -Id $process.Id -ErrorAction SilentlyContinue) {
        Assert-ListenerReady
        Write-ColorMsg $ColorGreen "✓ Service started successfully"
        $fallback = Select-String -Path $LOG_FILE -Pattern 'Preferred port [0-9]+ unavailable; using fallback port [0-9]+' -ErrorAction SilentlyContinue | Select-Object -Last 1
        if ($fallback) {
            Write-ColorMsg $ColorYellow "⚠ $($fallback.Matches[0].Value)"
        }
        Show-Listener
        Write-ColorMsg $ColorBlue "📋 Logs: Get-Content $LOG_FILE -Wait"
        Write-ColorMsg $ColorBlue "📋 Errors: Get-Content $ERR_LOG_FILE -Wait"
        Write-OtherCopies -OwnProcessId ([string]$process.Id) -OwnPort (Get-RunningPort)
    } else {
        Remove-Item $PID_FILE -Force -ErrorAction SilentlyContinue
        Get-Content $ERR_LOG_FILE -Tail 8 -ErrorAction SilentlyContinue
        Write-ColorMsg $ColorRed "✗ Failed to start service. Check logs: $LOG_FILE"
        Write-ColorMsg $ColorBlue "📋 Error log: $ERR_LOG_FILE"
        exit 1
    }
}

# Stop service
function Stop-DT4SMSService {
    if (-not (Test-Path $PID_FILE)) {
        Write-ColorMsg $ColorYellow "⚠ Service not running"
        return
    }
    
    $process = Get-RecordedService
    
    if (-not $process) {
        Write-ColorMsg $ColorYellow "⚠ Service not running (stale PID file)"
        Remove-Item $PID_FILE -Force
        return
    }
    
    Write-ColorMsg $ColorBlue "🛑 Stopping $APP_SHORT..."
    Stop-Process -InputObject $process -Force -ErrorAction Stop
    if (-not $process.WaitForExit(10000)) {
        Write-ColorMsg $ColorRed "Shutdown is unconfirmed. Check the saved process before retrying."
        exit 1
    }
    Remove-Item $PID_FILE -Force -ErrorAction SilentlyContinue
    Write-ColorMsg $ColorGreen "✓ Service stopped"
}

# Check status
function Get-ServiceStatus {
    if (-not (Test-Path $PID_FILE)) {
        Write-ColorMsg $ColorYellow "⚠ Service not running"
        Write-OtherCopies -OwnProcessId "" -OwnPort ""
        return $false
    }
    
    $process = Get-RecordedService
    if ($process) {
        $processId = $process.Id
        Assert-ListenerReady
        Write-ColorMsg $ColorGreen "✓ Service running (PID: $processId)"
        Show-Listener
        Write-StaleCodeWarning
        Write-OtherCopies -OwnProcessId ([string]$processId).Trim() -OwnPort (Get-RunningPort)
        return $true
    } else {
        Write-ColorMsg $ColorYellow "⚠ Service not running (stale PID file)"
        Remove-Item $PID_FILE -Force
        return $false
    }
}

# Uninstall
function Uninstall-Application {
    if (-not $ForceYes) {
        Write-ColorMsg $ColorYellow "⚠ This will remove $APP_SHORT and all its dependencies."
        $confirmation = Read-Host "Are you sure? (yes/no)"
        if ($confirmation -ne "yes") {
            Write-ColorMsg $ColorBlue "Uninstall cancelled"
            return
        }
    }
    
    Write-ColorMsg $ColorBlue "🗑️ Uninstalling $APP_SHORT..."
    
    # Stop service
    Stop-DT4SMSService
    
    # Remove virtual environment
    if (Test-Path $VENV_DIR) {
        Write-ColorMsg $ColorBlue "Removing virtual environment..."
        Remove-Item $VENV_DIR -Recurse -Force
    }
    
    # Remove manifest
    Remove-Item $MANIFEST_FILE -Force -ErrorAction SilentlyContinue
    
    # Remove logs
    Remove-Item $LOG_FILE -Force -ErrorAction SilentlyContinue
    Remove-Item $ERR_LOG_FILE -Force -ErrorAction SilentlyContinue
    
    Write-ColorMsg $ColorBlue "Private settings, keys, accounts, plugins and reports remain in place."
    
    Write-ColorMsg $ColorGreen "✓ Uninstall complete"
    Write-ColorMsg $ColorBlue "Source code remains in: $INSTALL_DIR"
}

# Main logic
if ($Help) {
    Show-Help
} elseif ($Start) {
    if (Test-Installation) {
        Start-DT4SMSService
    } else {
        Install-Dependencies
        Start-DT4SMSService
    }
} elseif ($Stop) {
    Stop-DT4SMSService
} elseif ($Restart) {
    Write-ColorMsg $ColorBlue "🔄 Restarting $APP_SHORT..."
    Stop-DT4SMSService
    Start-Sleep -Seconds 2
    if (-not (Test-Installation)) {
        Install-Dependencies
    }
    Start-DT4SMSService
} elseif ($Status) {
    if (-not (Get-ServiceStatus)) { exit 1 }
} elseif ($Uninstall) {
    Uninstall-Application
} else {
    # Default: install and start
    Write-ColorMsg $ColorBlue "═══════════════════════════════════════════════════"
    Write-ColorMsg $ColorGreen " $APP_NAME"
    Write-ColorMsg $ColorGreen " Version $VERSION"
    Write-ColorMsg $ColorBlue "═══════════════════════════════════════════════════"
    Write-Host ""
    
    if (Test-Installation) {
        Start-DT4SMSService
    } else {
        Write-ColorMsg $ColorBlue "Installing dependencies..."
        Install-Dependencies
        Start-DT4SMSService
    }
}

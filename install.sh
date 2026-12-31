#!/usr/bin/env bash
# Universal Installer for Splunk Discovery Tool
# Supports Windows (Git Bash/WSL), macOS, and Linux
# Version: 4.0.0-RC1

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Version and metadata
VERSION="4.0.0-RC1"
APP_NAME="Splunk Discovery Tool"
APP_SHORT="Splunk Discovery Tool"
LAUNCH_DIR="$(pwd)"
INSTALL_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MANIFEST_FILE="$INSTALL_DIR/.install_manifest.json"
PID_FILE="$INSTALL_DIR/.dt4sms.pid"
VENV_DIR="$INSTALL_DIR/.venv"
LOG_FILE="$INSTALL_DIR/dt4sms.log"
REQUIREMENTS_FILE="$INSTALL_DIR/requirements.txt"
DEFAULT_PORT="8003"
PYPI_INDEX_URL="https://pypi.org/simple"
PUBLIC_ONLY="no"
SELECTED_COMMAND=""
FORCE_YES_FLAG="no"

# Parse CLI arguments (supports global flags like --public_only)
parse_args() {
    for arg in "$@"; do
        case "$arg" in
            --public_only|--public-only)
                PUBLIC_ONLY="yes"
                ;;
            --force-yes)
                FORCE_YES_FLAG="yes"
                ;;
            --help|-h|--start|--stop|--restart|--status|--uninstall)
                SELECTED_COMMAND="$arg"
                ;;
            "")
                ;;
            *)
                print_msg "$RED" "Unknown option: $arg"
                echo ""
                show_help
                exit 1
                ;;
        esac
    done
}

# Run pip install command with fallback to public PyPI when custom index is unreachable
run_pip_with_fallback() {
    local description="$1"
    shift

    if [[ "$PUBLIC_ONLY" == "yes" ]]; then
        print_msg "$BLUE" "Using public PyPI only (--public_only enabled)..."
        if python -m pip "$@" --disable-pip-version-check --retries 2 --timeout 20 --index-url "$PYPI_INDEX_URL" --no-cache-dir; then
            return 0
        fi
        print_msg "$RED" "✗ ${description} failed while using public PyPI only."
        return 1
    fi

    if python -m pip "$@" --disable-pip-version-check --retries 2 --timeout 20; then
        return 0
    fi

    print_msg "$YELLOW" "⚠ ${description} failed with current pip index. Retrying with public PyPI..."

    if python -m pip "$@" --disable-pip-version-check --retries 2 --timeout 20 --index-url "$PYPI_INDEX_URL" --no-cache-dir; then
        return 0
    fi

    print_msg "$RED" "✗ ${description} failed. If a private pip index is configured, verify it is reachable or set PIP_INDEX_URL=https://pypi.org/simple and retry."
    return 1
}

# Detect OS
detect_os() {
    case "$(uname -s)" in
        Linux*)     OS="Linux";;
        Darwin*)    OS="macOS";;
        CYGWIN*|MINGW*|MSYS*) OS="Windows";;
        *)          OS="Unknown";;
    esac
    echo "$OS"
}

# Print colored message
print_msg() {
    local color=$1
    local msg=$2
    echo -e "${color}${msg}${NC}"
}

# Show help
show_help() {
    cat << EOF
${GREEN}${APP_NAME} v${VERSION}${NC}

${BLUE}USAGE:${NC}
    ./install.sh [OPTIONS]

${BLUE}OPTIONS:${NC}
    ${GREEN}(no arguments)${NC}    Install dependencies and start service
    ${GREEN}--help${NC}            Show this help message
    ${GREEN}--public_only${NC}     Use only public PyPI (skip any configured private indexes)
    ${GREEN}--start${NC}           Start the service
    ${GREEN}--stop${NC}            Stop the service
    ${GREEN}--restart${NC}         Restart the service
    ${GREEN}--status${NC}          Check service status
    ${GREEN}--uninstall${NC}       Uninstall application (prompts for confirmation)
    ${GREEN}--force-yes${NC}       Skip confirmation prompts (use with --uninstall)

${BLUE}EXAMPLES:${NC}
    ./install.sh                    # Install and start
    ./install.sh --public_only      # Install via public PyPI only
    ./install.sh --start --public_only
    ./install.sh --stop             # Stop service
    ./install.sh --restart          # Restart service
    ./install.sh --uninstall        # Uninstall with confirmation
    ./install.sh --uninstall --force-yes  # Uninstall without prompts

${BLUE}SERVICE INFO:${NC}
    Default Port: 8003
    Web Interface: http://127.0.0.1:8003/?ui=4
    Settings: Click gear icon in web UI

${BLUE}SUPPORT:${NC}
    GitHub: https://github.com/LeiterConsulting/splunk-discovery-tool
    Version: ${VERSION}
EOF
}

# SHA-256 of requirements.txt, so a git pull that changes dependencies triggers a reinstall
requirements_hash() {
    local python_cmd=$1
    "$python_cmd" -c 'import hashlib, sys; print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' "$REQUIREMENTS_FILE" 2>/dev/null || echo ""
}

# Create manifest of installed dependencies
create_manifest() {
    local python_version=$1
    local pip_version=$2
    local requirements_sha256
    requirements_sha256=$(requirements_hash python)
    
    cat > "$MANIFEST_FILE" << EOF
{
  "version": "${VERSION}",
  "requirements_sha256": "${requirements_sha256}",
  "installed_at": "$(date -u +"%Y-%m-%dT%H:%M:%SZ")",
  "os": "$(detect_os)",
  "python": {
    "version": "${python_version}",
    "location": "$(command -v python3 || command -v python)"
  },
  "pip": {
    "version": "${pip_version}"
  },
  "dependencies": [
    "fastapi",
    "uvicorn",
    "cryptography",
    "pyyaml",
    "aiohttp",
    "python-multipart",
    "httpx",
    "openai",
    "requests"
  ],
  "virtual_env": "${VENV_DIR}"
}
EOF
    print_msg "$GREEN" "✓ Installation manifest created"
}

# Quick version check
quick_check() {
    if [[ ! -f "$MANIFEST_FILE" ]]; then
        return 1
    fi
    
    # Check if manifest version matches
    if command -v python3 &> /dev/null || command -v python &> /dev/null; then
        PYTHON_CMD=$(command -v python3 || command -v python)
        manifest_version=$("$PYTHON_CMD" -c 'import json, sys; print(json.load(open(sys.argv[1])).get("version", ""))' "$MANIFEST_FILE" 2>/dev/null || echo "")
        manifest_requirements=$("$PYTHON_CMD" -c 'import json, sys; print(json.load(open(sys.argv[1])).get("requirements_sha256", ""))' "$MANIFEST_FILE" 2>/dev/null || echo "")
        current_requirements=$(requirements_hash "$PYTHON_CMD")
        if [[ "$manifest_version" == "$VERSION" ]] && [[ -d "$VENV_DIR" ]]; then
            if [[ -n "$current_requirements" ]] && [[ "$manifest_requirements" != "$current_requirements" ]]; then
                print_msg "$YELLOW" "⚠ requirements.txt changed since the last install (for example after git pull). Updating Python packages..."
                return 1
            fi
            print_msg "$GREEN" "✓ Installation up-to-date (v${VERSION})"
            return 0
        fi
    fi
    return 1
}

# Install dependencies
install_deps() {
    print_msg "$BLUE" "🔧 Installing dependencies..."
    
    # Check for Python
    if command -v python3 &> /dev/null; then
        PYTHON_CMD="python3"
    elif command -v python &> /dev/null; then
        PYTHON_CMD="python"
    else
        print_msg "$RED" "✗ Python 3 not found. Please install Python 3.11+"
        exit 1
    fi
    
    PYTHON_VERSION=$($PYTHON_CMD --version 2>&1 | awk '{print $2}')
    print_msg "$GREEN" "✓ Python ${PYTHON_VERSION} found"
    
    # Create virtual environment
    if [[ ! -d "$VENV_DIR" ]]; then
        print_msg "$BLUE" "Creating virtual environment..."
        $PYTHON_CMD -m venv "$VENV_DIR"
    fi
    
    # Activate virtual environment
    if [[ "$(detect_os)" == "Windows" ]]; then
        source "$VENV_DIR/Scripts/activate"
    else
        source "$VENV_DIR/bin/activate"
    fi
    
    # Upgrade pip
    print_msg "$BLUE" "Upgrading pip..."
    run_pip_with_fallback "pip upgrade" install --upgrade pip -q
    PIP_VERSION=$(pip --version | awk '{print $2}')
    print_msg "$GREEN" "✓ pip ${PIP_VERSION}"
    
    # Install requirements
    print_msg "$BLUE" "Installing Python packages..."
    run_pip_with_fallback "dependency installation" install -q -r "$REQUIREMENTS_FILE"
    print_msg "$GREEN" "✓ All dependencies installed"
    
    # Create manifest
    create_manifest "$PYTHON_VERSION" "$PIP_VERSION"
}

check_frontend_bundle_sync() {
    local sync_check_script="$INSTALL_DIR/tools/check_frontend_sync.py"
    if [[ ! -f "$sync_check_script" ]]; then
        return 0
    fi

    if ! python "$sync_check_script" --quiet; then
        print_msg "$YELLOW" "⚠ Frontend static assets are out of sync with src/web_app.py."
        print_msg "$YELLOW" "  The app can still start, but the shipped static frontend may be stale."
        print_msg "$BLUE" "  Run: npm run build:frontend"
    fi
}

# Report the listener and browser URL separately, including wildcard and IPv6 binds.
running_url() {
    # 3.9 indented the banner. Git Bash may also see Windows line endings.
    sed -nE 's|^[[:space:]]*Web Interface: (http://[^[:space:]]+)[[:space:]]*$|\1|p' "$LOG_FILE" 2>/dev/null | tail -1 || true
}

listener_ready() {
    grep -q 'Uvicorn running on ' "$LOG_FILE" 2>/dev/null && [[ -n "$(running_url)" ]]
}

require_listener() {
    if ! listener_ready; then
        print_msg "$RED" "Startup is unconfirmed. The process exists, but its log does not show a ready web interface."
        print_msg "$BLUE" "Check $LOG_FILE and run ./install.sh --status again."
        return 1
    fi
}

running_port() {
    local port
    port=$(running_url | sed -nE 's/.*:([0-9]+)(\/.*)?$/\1/p')
    echo "${port:-$DEFAULT_PORT}"
}

show_listener() {
    local address
    address=$(grep '^Listen address: ' "$LOG_FILE" 2>/dev/null | tail -1 || true)
    [[ -z "$address" ]] || print_msg "$BLUE" "$address"
    print_msg "$BLUE" "📡 Web interface: $(running_url)"
}

# Prints the first code file changed after the running service started (empty when none)
code_changed_since_start() {
    if [[ ! -f "$PID_FILE" ]]; then
        return 0
    fi
    find "$INSTALL_DIR/src" "$REQUIREMENTS_FILE" -newer "$PID_FILE" -type f \
        \( -name '*.py' -o -name '*.html' -o -name '*.js' -o -name '*.css' -o -name 'requirements.txt' \) \
        -not -path '*/__pycache__/*' -not -path '*/node_modules/*' -print -quit 2>/dev/null || true
}

warn_if_running_old_code() {
    local changed
    changed=$(code_changed_since_start)
    if [[ -n "$changed" ]]; then
        print_msg "$YELLOW" "⚠ The code changed after the service started (${changed#"$INSTALL_DIR"/} is newer)."
        print_msg "$YELLOW" "  The running service still uses the old version until it restarts."
        print_msg "$BLUE" "  Run: ./install.sh --restart"
    fi
}

# "port pid" for every listener on the ports the app can use (8003 and the 20 fallback ports)
app_port_listeners() {
    local last=$((DEFAULT_PORT + 20))
    if command -v lsof > /dev/null 2>&1; then
        lsof -nP -iTCP:"$DEFAULT_PORT-$last" -sTCP:LISTEN 2>/dev/null \
            | awk 'NR > 1 { n = split($9, parts, ":"); print parts[n], $2 }' | sort -un
    elif command -v ss > /dev/null 2>&1; then
        ss -ltnpH 2>/dev/null | awk -v lo="$DEFAULT_PORT" -v hi="$last" '{
            n = split($4, parts, ":"); port = parts[n] + 0
            if (port >= lo && port <= hi && match($0, /pid=[0-9]+/)) print port, substr($0, RSTART + 4, RLENGTH - 4)
        }' | sort -un
    fi
}

# A port number alone cannot identify another installation. Never print process arguments.
report_other_copies() {
    local own_pid="$1" own_port="$2"
    local listeners port pid header=""
    listeners=$(app_port_listeners)
    if [[ -z "$listeners" ]]; then
        return 0
    fi
    while read -r port pid; do
        if [[ -z "$port" ]] || [[ -z "$pid" ]] || [[ "$pid" == "$own_pid" ]] || [[ "$port" == "$own_port" ]]; then
            continue
        fi
        if [[ -z "$header" ]]; then
            print_msg "$YELLOW" "⚠ Other programs are using the app's ports on this computer:"
            header="yes"
        fi
        print_msg "$YELLOW" "    port $port: PID $pid"
    done <<< "$listeners"
}

# Keep the numeric 3.9 PID file. A copied or reused PID must never target another process.
matches_installation() {
    local pid=$1 elapsed args interpreter timestamp now
    if [[ "$(detect_os)" == "Windows" ]]; then
        # Git Bash tracks an MSYS PID. Resolve its native PID before inspecting the launch.
        local winpid
        winpid=$(ps -p "$pid" | awk 'NR==1 {for(i=1;i<=NF;i++) if($i=="WINPID") n=i} NR==2 && n {print $n}')
        [[ "$winpid" =~ ^[1-9][0-9]*$ ]] || return 1
        DISCOVERY_WINPID="$winpid" DISCOVERY_ROOT="$(cygpath -w "$INSTALL_DIR")" powershell.exe -NoProfile -Command '
            $ErrorActionPreference = "Stop"
            $p = Get-CimInstance Win32_Process -Filter "ProcessId = $env:DISCOVERY_WINPID"
            $file = Get-Item -LiteralPath (Join-Path $env:DISCOVERY_ROOT ".dt4sms.pid")
            $scriptPath = [regex]::Escape((Join-Path $env:DISCOVERY_ROOT "src\main.py"))
            if ($p.Name -ne "python.exe" -or !$p.CreationDate -or $p.CreationDate -gt $file.LastWriteTime.AddSeconds(1) -or
                $p.CommandLine.Replace("/", "\") -notmatch ("^(?:\x22[^\x22]+\x22|\S+)\s+\x22?" + $scriptPath + "\x22?$")) { exit 1 }
        ' 2>/dev/null
        return $?
    fi

    # etime is [[days-]hours:]minutes:seconds on both BSD and GNU ps.
    now=$(date +%s) || return 1
    read -r elapsed args < <(ps -ww -p "$pid" -o etime= -o command= 2>/dev/null) || return 1
    [[ "$args" == *" $INSTALL_DIR/src/main.py" ]] || return 1
    interpreter=${args%" $INSTALL_DIR/src/main.py"}
    [[ "${interpreter##*/}" =~ ^[Pp]ython([0-9]+([.][0-9]+)?)?$ ]] || return 1
    if [[ "$(detect_os)" == "macOS" ]]; then
        timestamp=$(stat -f %m "$PID_FILE") || return 1
    else
        timestamp=$(stat -c %Y "$PID_FILE") || return 1
    fi
    [[ "$elapsed" =~ ^([0-9]+-)?([0-9]+:)?[0-9]+:[0-9]+$ ]] || return 1
    awk -v now="$now" -v stamp="$timestamp" -F '[-:]' '{
        age = $NF + 60 * $(NF-1) + (NF >= 3 ? 3600 * $(NF-2) : 0) + (NF == 4 ? 86400 * $1 : 0)
        exit (now - age > stamp + 1)
    }' <<< "$elapsed"
}

refuse_unverified_pid() {
    print_msg "$RED" "Cannot verify the saved PID belongs to this installation. Check $PID_FILE before retrying."
    exit 1
}

recorded_service_running() {
    PID=$(cat "$PID_FILE") || refuse_unverified_pid
    [[ "$PID" =~ ^[1-9][0-9]{0,8}$ && "$PID" != 1 ]] || refuse_unverified_pid
    ps -p "$PID" > /dev/null 2>&1 || return 1
    matches_installation "$PID" || refuse_unverified_pid
}

# Warn when an earlier launch from another folder left settings there; the app reads them from the folder it starts in
warn_about_settings_elsewhere() {
    if [[ "$LAUNCH_DIR" == "$INSTALL_DIR" ]]; then
        return 0
    fi
    if [[ -f "$LAUNCH_DIR/config.encrypted" ]] && [[ ! -f "$INSTALL_DIR/config.encrypted" ]]; then
        print_msg "$YELLOW" "⚠ Found saved settings in $LAUNCH_DIR, but the app now always runs from $INSTALL_DIR."
        print_msg "$YELLOW" "  This creates a separate installation. To recover existing work, back up the entire stopped installation."
        print_msg "$YELLOW" "  Include config.encrypted, .config.key, security.db and sidecars, all of output/ and .discovery-plugins/."
        print_msg "$YELLOW" "  Verify the backup and restore to a separate empty folder. Keep both installations intact."
    fi
}

# Start service
start_service() {
    # Check if already running
    if [[ -f "$PID_FILE" ]]; then
        if recorded_service_running; then
            require_listener || return 1
            print_msg "$YELLOW" "⚠ Service already running (PID: $PID)"
            show_listener
            warn_if_running_old_code
            report_other_copies "$PID" "$(running_port)"
            return 0
        fi
    fi

    warn_about_settings_elsewhere
    
    print_msg "$BLUE" "🚀 Starting ${APP_SHORT}..."
    
    # Activate virtual environment
    if [[ "$(detect_os)" == "Windows" ]]; then
        source "$VENV_DIR/Scripts/activate"
    else
        source "$VENV_DIR/bin/activate"
    fi

    check_frontend_bundle_sync
    
    # main() has already changed to the install folder: settings, keys and output are stored relative to it
    # Clear any prior readiness message before the background process is scheduled.
    : > "$LOG_FILE"
    PYTHONUNBUFFERED=1 nohup python "$INSTALL_DIR/src/main.py" > "$LOG_FILE" 2>&1 &
    echo $! > "$PID_FILE"
    
    # A configured non-default port is normal. Only the app knows if it had to fall back.
    for _ in {1..40}; do
        if ! ps -p "$(cat "$PID_FILE")" > /dev/null 2>&1; then
            break
        fi
        if listener_ready; then
            break
        fi
        sleep 0.5
    done
    
    # Do not announce a listener until the socket has actually opened.
    if ps -p "$(cat "$PID_FILE")" > /dev/null 2>&1; then
        require_listener || return 1
        print_msg "$GREEN" "✓ Service started successfully"
        local fallback
        fallback=$(grep -Eo 'Preferred port [0-9]+ unavailable; using fallback port [0-9]+' "$LOG_FILE" | tail -1 || true)
        if [[ -n "$fallback" ]]; then
            print_msg "$YELLOW" "⚠ $fallback"
        fi
        show_listener
        print_msg "$BLUE" "📋 Logs: tail -f $LOG_FILE"
        report_other_copies "$(cat "$PID_FILE")" "$(running_port)"
    else
        print_msg "$RED" "✗ Failed to start service. Last lines of $LOG_FILE:"
        tail -n 20 "$LOG_FILE" 2>/dev/null || true
        rm -f "$PID_FILE"
        exit 1
    fi
}

# Stop service
stop_service() {
    if [[ ! -f "$PID_FILE" ]]; then
        print_msg "$YELLOW" "⚠ Service not running"
        return 0
    fi
    
    if ! recorded_service_running; then
        print_msg "$YELLOW" "⚠ Service not running (stale PID file)"
        rm -f "$PID_FILE"
        return 0
    fi
    
    print_msg "$BLUE" "🛑 Stopping ${APP_SHORT}..."
    kill "$PID"
    
    # Wait for graceful shutdown
    for i in {1..10}; do
        if ! ps -p "$PID" > /dev/null 2>&1; then
            break
        fi
        sleep 1
    done
    
    # Force kill if still running
    if ps -p "$PID" > /dev/null 2>&1; then
        matches_installation "$PID" || refuse_unverified_pid
        print_msg "$YELLOW" "Force killing process..."
        kill -9 "$PID"
    fi
    
    rm -f "$PID_FILE"
    print_msg "$GREEN" "✓ Service stopped"
}

# Service status
check_status() {
    if [[ ! -f "$PID_FILE" ]]; then
        print_msg "$YELLOW" "⚠ Service not running"
        report_other_copies "" ""
        return 1
    fi
    
    if recorded_service_running; then
        require_listener || return 1
        print_msg "$GREEN" "✓ Service running (PID: $PID)"
        show_listener
        warn_if_running_old_code
        report_other_copies "$PID" "$(running_port)"
        return 0
    else
        print_msg "$YELLOW" "⚠ Service not running (stale PID file)"
        rm -f "$PID_FILE"
        return 1
    fi
}

# Uninstall
uninstall() {
    local force_yes=$1
    
    if [[ "$force_yes" != "yes" ]]; then
        print_msg "$YELLOW" "⚠ This will remove ${APP_SHORT} and all its dependencies."
        read -p "Are you sure? (yes/no): " confirmation
        if [[ "$confirmation" != "yes" ]]; then
            print_msg "$BLUE" "Uninstall cancelled"
            exit 0
        fi
    fi
    
    print_msg "$BLUE" "🗑️  Uninstalling ${APP_SHORT}..."
    
    # Stop service
    stop_service
    
    # Remove virtual environment
    if [[ -d "$VENV_DIR" ]]; then
        print_msg "$BLUE" "Removing virtual environment..."
        rm -rf "$VENV_DIR"
    fi
    
    # Remove manifest
    rm -f "$MANIFEST_FILE"
    
    # Remove logs
    rm -f "$LOG_FILE"
    
    print_msg "$BLUE" "Private settings, keys, accounts, plugins and reports remain in place."
    
    print_msg "$GREEN" "✓ Uninstall complete"
    print_msg "$BLUE" "Source code remains in: $INSTALL_DIR"
}

# Main logic
main() {
    parse_args "$@"
    cd "$INSTALL_DIR"

    case "${SELECTED_COMMAND:-}" in
        --help|-h)
            show_help
            ;;
        --start)
            if quick_check; then
                start_service
            else
                install_deps
                start_service
            fi
            ;;
        --stop)
            stop_service
            ;;
        --restart)
            echo -e "${BLUE}🔄 Restarting $APP_SHORT...${NC}"
            stop_service
            sleep 2
            if ! quick_check; then
                install_deps
            fi
            start_service
            ;;
        --status)
            check_status
            ;;
        --uninstall)
            if [[ "$FORCE_YES_FLAG" == "yes" ]]; then
                uninstall "yes"
            else
                uninstall "no"
            fi
            ;;
        "")
            print_msg "$BLUE" "═══════════════════════════════════════════════════"
            print_msg "$GREEN" " ${APP_NAME}"
            print_msg "$GREEN" " Version ${VERSION}"
            print_msg "$BLUE" "═══════════════════════════════════════════════════"
            echo ""
            
            if quick_check; then
                start_service
            else
                print_msg "$BLUE" "Installing dependencies..."
                install_deps
                start_service
            fi
            ;;
        *)
            print_msg "$RED" "Unknown option: ${SELECTED_COMMAND}"
            echo ""
            show_help
            exit 1
            ;;
    esac
}

# Run main
main "$@"

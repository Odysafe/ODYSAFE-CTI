#!/bin/bash

# ============================================================================
# Odysafe CTI Platform Uninstallation Script
# Removes the optional systemd service when present.
# ============================================================================

set -e

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
BOLD='\033[1m'
NC='\033[0m'

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
case "${1:---native}" in
    --docker)
        [ "$#" -eq 1 ] || { echo "Usage: ./uninstall.sh --docker" >&2; exit 2; }
        . "$SCRIPT_DIR/tools/common.sh"
        printf 'Remove Docker containers and networks for project %s? [y/N] ' "${COMPOSE_PROJECT_NAME:-odysafe-cti}"
        if ! IFS= read -r answer || [[ ! "$answer" =~ ^[Yy]([Ee][Ss])?$ ]]; then
            echo "Docker uninstallation cancelled."
            exit 0
        fi
        # Compose removes networks referenced by the selected configuration.
        for CTI_NETWORK in connected isolated; do
            export CTI_NETWORK
            compose down
        done
        printf 'Docker deployment removed. Workspace retained at %s. Images retained.\n' "$CTI_STATE_DIR"
        exit 0 ;;
    --native) [ "$#" -le 1 ] || exit 2 ;;
    *) echo "Usage: ./uninstall.sh [--native | --docker]" >&2; exit 2 ;;
esac
SCRIPT_DIR="${CTI_INSTALL_DIR:-$SCRIPT_DIR}"
[ -f "$SCRIPT_DIR/cti-platform/app.py" ] || { echo 'Native application directory not found.' >&2; exit 1; }
SERVICE_NAME="odysafe-cti"
SERVICE_FILE="/etc/systemd/system/${SERVICE_NAME}.service"
SERVICE_ENV_FILE="/etc/${SERVICE_NAME}.env"

run_as_root() {
    if [ "$(id -u)" -eq 0 ]; then
        "$@"
    else
        sudo "$@"
    fi
}

remove_persistent_service() {
    if [ -e "$SERVICE_FILE" ] || [ -e "/etc/init.d/$SERVICE_NAME" ]; then
        "$SCRIPT_DIR/scripts/install-service.sh" remove
    fi
    if [ -e "$SERVICE_ENV_FILE" ]; then
        run_as_root rm -f "$SERVICE_ENV_FILE"
    fi
    echo -e "${GREEN}[SUCCESS]${NC} Persistent service and service environment removed"
}

echo -e "${BLUE}[INFO]${NC} Odysafe CTI Platform Uninstaller"
echo ""
echo -e "${YELLOW}Native uninstall removes the service and virtual environment. Choose below which workspace data to remove.${NC}"
echo "Location: $SCRIPT_DIR"
echo ""

read -p "Continue with uninstallation? [y/N]: " -r
echo ""

if [[ ! $REPLY =~ ^[Yy]([Ee][Ss])?$ ]]; then
    echo -e "${BLUE}[INFO]${NC} Uninstallation cancelled."
    exit 0
fi

remove_persistent_service

echo -e "${BLUE}[INFO]${NC} Removing virtual environment..."
rm -rf "$SCRIPT_DIR/venv"
echo -e "${GREEN}[SUCCESS]${NC} Virtual environment removed"

echo -e "${BLUE}[INFO]${NC} Removing ODYSAFE runtime cache..."
find "$SCRIPT_DIR/cti-platform" \
    -path "$SCRIPT_DIR/cti-platform/modules/cache" -prune -o \
    -type d \( -name "__pycache__" -o -name ".pytest_cache" -o -name ".mypy_cache" -o -name ".ruff_cache" \) \
    -exec rm -rf {} +
find "$SCRIPT_DIR/cti-platform" \
    -path "$SCRIPT_DIR/cti-platform/modules/cache" -prune -o \
    -type f \( -name "*.pyc" -o -name "*.pyo" \) \
    -exec rm -f -- {} +
echo -e "${GREEN}[SUCCESS]${NC} ODYSAFE runtime cache removed"

echo ""
read -p "Remove database (all IOCs, sources, settings, incidents)? [y/N]: " -r
echo ""

if [[ $REPLY =~ ^[Yy]([Ee][Ss])?$ ]]; then
    rm -rf "$SCRIPT_DIR/cti-platform/database"
    echo -e "${GREEN}[SUCCESS]${NC} Database removed"
else
    echo -e "${BLUE}[INFO]${NC} Database kept"
fi

echo ""
read -p "Remove uploaded files? [y/N]: " -r
echo ""

if [[ $REPLY =~ ^[Yy]([Ee][Ss])?$ ]]; then
    rm -rf "$SCRIPT_DIR/cti-platform/uploads"
    echo -e "${GREEN}[SUCCESS]${NC} Uploaded files removed"
else
    echo -e "${BLUE}[INFO]${NC} Uploaded files kept"
fi

echo ""
read -p "Remove exported outputs (IOC exports, STIX conversions, reports)? [y/N]: " -r
echo ""

if [[ $REPLY =~ ^[Yy]([Ee][Ss])?$ ]]; then
    rm -rf "$SCRIPT_DIR/cti-platform/outputs"
    echo -e "${GREEN}[SUCCESS]${NC} Output files removed"
else
    echo -e "${BLUE}[INFO]${NC} Output files kept"
fi

echo ""
read -p "Remove modules cache files? [y/N]: " -r
echo ""

if [[ $REPLY =~ ^[Yy]([Ee][Ss])?$ ]]; then
    rm -rf "$SCRIPT_DIR/cti-platform/modules/cache"
    echo -e "${GREEN}[SUCCESS]${NC} Modules cache files removed"
else
    echo -e "${BLUE}[INFO]${NC} Modules cache files kept"
fi

echo ""
read -p "Remove cloned CTI repositories (DeepDarkCTI, Ransomware Matrix, Data-Shield)? [y/N]: " -r
echo ""

if [[ $REPLY =~ ^[Yy]([Ee][Ss])?$ ]]; then
    rm -rf "$SCRIPT_DIR/cti-platform/modules/deepdarkCTI-main"
    rm -rf "$SCRIPT_DIR/cti-platform/modules/Ransomware-Tool-Matrix-main"
    rm -rf "$SCRIPT_DIR/cti-platform/modules/ThreatIntel-Reports-main"
    rm -rf "$SCRIPT_DIR/cti-platform/modules/data_shield"
    echo -e "${GREEN}[SUCCESS]${NC} Cloned repositories removed"
else
    echo -e "${BLUE}[INFO]${NC} Cloned repositories kept"
fi

echo ""
read -p "Remove cached MITRE ATT&CK data (enterprise-attack.json)? [y/N]: " -r
echo ""

if [[ $REPLY =~ ^[Yy]([Ee][Ss])?$ ]]; then
    rm -f "$SCRIPT_DIR/docs/enterprise-attack.json"
    rm -f "$SCRIPT_DIR/docs/enterprise-attack.json.backup"
    rm -f "$SCRIPT_DIR/docs/enterprise-attack.json.gz"
    rm -f "$SCRIPT_DIR/docs/enterprise-attack-v19.0.xlsx"
    echo -e "${GREEN}[SUCCESS]${NC} MITRE ATT&CK data files removed"
else
    echo -e "${BLUE}[INFO]${NC} MITRE ATT&CK data files kept"
fi

echo ""
read -p "Remove SSL certificates? [y/N]: " -r
echo ""

if [[ $REPLY =~ ^[Yy]([Ee][Ss])?$ ]]; then
    rm -rf "$SCRIPT_DIR/cti-platform/ssl"
    echo -e "${GREEN}[SUCCESS]${NC} SSL certificates removed"
else
    echo -e "${BLUE}[INFO]${NC} SSL certificates kept"
fi

echo ""
read -r -p "Remove CTI Memory notes and indexes? [y/N]: "
if [[ $REPLY =~ ^[Yy]([Ee][Ss])?$ ]]; then
    rm -rf "$SCRIPT_DIR/cti-platform/data/zettelforge"
fi
echo -e "${GREEN}${BOLD}========================================${NC}"
echo -e "${GREEN}${BOLD}  Uninstallation Complete${NC}"
echo -e "${GREEN}${BOLD}========================================${NC}"
echo ""
echo -e "${YELLOW}To completely remove ODYSAFE-CTI, delete this directory:${NC}"
echo "  rm -rf $SCRIPT_DIR"
echo ""

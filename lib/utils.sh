#!/usr/bin/env bash
#
# Utility functions for Linux Hardening Audit
#

# Log an informational message
log_info() {
    local message="$1"
    if [[ "${QUIET_MODE:-false}" != "true" ]]; then
        echo -e "${BLUE}[INFO]${NC} ${message}"
    fi
}

# Log a warning message
log_warning() {
    local message="$1"
    echo -e "${YELLOW}[WARNING]${NC} ${message}"
}

# Log an error message
log_error() {
    local message="$1"
    echo -e "${RED}[ERROR]${NC} ${message}" >&2
}

# Log a section header
log_section() {
    local section="$1"
    echo ""
    echo -e "${BLUE}========================================${NC}"
    echo -e "${BLUE}${section}${NC}"
    echo -e "${BLUE}========================================${NC}"
}

# Log a passed check
log_pass() {
    local check_name="$1"
    local details="${2:-}"
    ((CHECKS_PASSED++))
    echo -e "  ${GREEN}[PASS]${NC} ${check_name}"
    if [[ -n "${details}" ]]; then
        echo -e "         ${details}"
    fi
}

# Log a failed check
log_fail() {
    local check_name="$1"
    local details="${2:-}"
    ((CHECKS_FAILED++))
    echo -e "  ${RED}[FAIL]${NC} ${check_name}"
    if [[ -n "${details}" ]]; then
        echo -e "         ${details}"
    fi
}

# Log a warning check
log_warn() {
    local check_name="$1"
    local details="${2:-}"
    ((CHECKS_WARNING++))
    echo -e "  ${YELLOW}[WARN]${NC} ${check_name}"
    if [[ -n "${details}" ]]; then
        echo -e "         ${details}"
    fi
}

# Log a skipped check
log_skip() {
    local check_name="$1"
    local reason="${2:-}"
    ((CHECKS_SKIPPED++))
    echo -e "  ${YELLOW}[SKIP]${NC} ${check_name}"
    if [[ -n "${reason}" ]]; then
        echo -e "         Reason: ${reason}"
    fi
}

# Check if a command exists
command_exists() {
    local cmd="$1"
    command -v "${cmd}" >/dev/null 2>&1
}

# Check if a file exists and is readable
file_exists() {
    local file="$1"
    [[ -f "${file}" && -r "${file}" ]]
}

# Get a configuration value from a file
# Usage: get_config_value "KEY" "/path/to/config"
get_config_value() {
    local key="$1"
    local file="$2"
    local default="${3:-}"

    if [[ -f "${file}" ]]; then
        local value
        value=$(grep -E "^${key}=" "${file}" 2>/dev/null | cut -d'=' -f2- | tr -d '"' | tr -d "'")
        if [[ -n "${value}" ]]; then
            echo "${value}"
            return 0
        fi
    fi

    echo "${default}"
}

# Check if running in a container
is_container() {
    if [[ -f "/.dockerenv" ]]; then
        return 0
    fi

    if [[ -f "/proc/1/cgroup" ]]; then
        if grep -q "docker\|lxc\|container" "/proc/1/cgroup" 2>/dev/null; then
            return 0
        fi
    fi

    if [[ -n "${KUBERNETES_SERVICE_HOST:-}" ]]; then
        return 0
    fi

    return 1
}

# Get the init system
get_init_system() {
    if [[ -d "/run/systemd/system" ]]; then
        echo "systemd"
    elif [[ -x "/etc/init.d/" ]]; then
        echo "sysvinit"
    elif [[ -x "/sbin/initctl" ]]; then
        echo "upstart"
    else
        echo "unknown"
    fi
}

# Safely read a file, return empty if not readable
safe_read_file() {
    local file="$1"
    if [[ -r "${file}" ]]; then
        cat "${file}" 2>/dev/null || echo ""
    else
        echo ""
    fi
}

# Check if a kernel module is loaded
is_module_loaded() {
    local module="$1"
    if [[ -f "/proc/modules" ]]; then
        grep -q "^${module} " "/proc/modules" 2>/dev/null
        return $?
    fi
    return 1
}

# Get kernel parameter value
get_kernel_param() {
    local param="$1"
    local value=""

    if [[ -f "/proc/sys/${param//./\/}" ]]; then
        value=$(cat "/proc/sys/${param//./\/}" 2>/dev/null)
    fi

    echo "${value}"
}

# Format bytes to human readable
format_bytes() {
    local bytes="$1"
    if [[ ${bytes} -ge 1073741824 ]]; then
        echo "$((bytes / 1073741824))GB"
    elif [[ ${bytes} -ge 1048576 ]]; then
        echo "$((bytes / 1048576))MB"
    elif [[ ${bytes} -ge 1024 ]]; then
        echo "$((bytes / 1024))KB"
    else
        echo "${bytes}B"
    fi
}

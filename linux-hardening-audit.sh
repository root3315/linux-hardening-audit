#!/usr/bin/env bash
#
# Linux Hardening Audit Tool
# Audits Linux security configurations and compliance
#

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCRIPT_NAME="$(basename "$0")"
VERSION="1.0.0"

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Global counters
CHECKS_PASSED=0
CHECKS_FAILED=0
CHECKS_WARNING=0
CHECKS_SKIPPED=0

# Configuration
CONFIG_FILE="${HOME}/.linux-hardening-audit.conf"
OUTPUT_DIR="${SCRIPT_DIR}/reports"
TIMESTAMP="$(date +%Y%m%d_%H%M%S)"

# Source library modules
source "${SCRIPT_DIR}/lib/utils.sh"
source "${SCRIPT_DIR}/lib/checks.sh"
source "${SCRIPT_DIR}/lib/report.sh"

# Print usage information
usage() {
    cat << EOF
Usage: ${SCRIPT_NAME} [OPTIONS]

Linux Security Hardening Audit Tool v${VERSION}

OPTIONS:
    -h, --help          Show this help message
    -v, --version       Show version information
    -c, --config FILE   Use custom configuration file
    -o, --output DIR    Output directory for reports (default: ./reports)
    -f, --format FMT    Output format: text, json, html (default: text)
    -s, --section SEC   Run specific section only (ssh, users, firewall, kernel, services)
    -q, --quiet         Suppress verbose output
    --no-color          Disable colored output

SECTIONS:
    ssh         SSH daemon configuration checks
    users       User account and authentication checks
    firewall    Firewall and network security checks
    kernel      Kernel parameter hardening checks
    services    Running services and daemons checks

EXAMPLES:
    ${SCRIPT_NAME}                          # Run all checks
    ${SCRIPT_NAME} -s ssh                   # Run only SSH checks
    ${SCRIPT_NAME} -f json -o /tmp/reports  # Output JSON report
    ${SCRIPT_NAME} --no-color               # Run without colors

EOF
}

# Print version
version() {
    echo "${SCRIPT_NAME} version ${VERSION}"
}

# Parse command line arguments
parse_args() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            -h|--help)
                usage
                exit 0
                ;;
            -v|--version)
                version
                exit 0
                ;;
            -c|--config)
                CONFIG_FILE="$2"
                shift 2
                ;;
            -o|--output)
                OUTPUT_DIR="$2"
                shift 2
                ;;
            -f|--format)
                OUTPUT_FORMAT="$2"
                shift 2
                ;;
            -s|--section)
                RUN_SECTION="$2"
                shift 2
                ;;
            -q|--quiet)
                QUIET_MODE=true
                shift
                ;;
            --no-color)
                RED=""
                GREEN=""
                YELLOW=""
                BLUE=""
                NC=""
                shift
                ;;
            *)
                log_error "Unknown option: $1"
                usage
                exit 1
                ;;
        esac
    done
}

# Initialize the audit environment
init_audit() {
    log_info "Initializing Linux Hardening Audit..."
    
    # Create output directory
    if [[ ! -d "${OUTPUT_DIR}" ]]; then
        mkdir -p "${OUTPUT_DIR}" || {
            log_error "Failed to create output directory: ${OUTPUT_DIR}"
            exit 1
        }
    fi
    
    # Check for root privileges (required for some checks)
    if [[ $EUID -ne 0 ]]; then
        log_warning "Some checks require root privileges. Running with limited scope."
        ROOT_AVAILABLE=false
    else
        ROOT_AVAILABLE=true
    fi
    
    # Load configuration if exists
    if [[ -f "${CONFIG_FILE}" ]]; then
        log_info "Loading configuration from ${CONFIG_FILE}"
        # shellcheck source=/dev/null
        source "${CONFIG_FILE}"
    fi
    
    log_info "Audit initialized successfully"
}

# Run SSH hardening checks
run_ssh_checks() {
    log_section "SSH Configuration Checks"
    
    check_ssh_permit_root_login
    check_ssh_password_auth
    check_ssh_permit_empty_passwords
    check_ssh_x11_forwarding
    check_ssh_max_auth_tries
    check_ssh_protocol_version
    check_ssh_host_keys
    check_ssh_banner
}

# Run user account checks
run_user_checks() {
    log_section "User Account Checks"
    
    check_root_password
    check_uid_0_accounts
    check_empty_passwords
    check_password_aging
    check_inactive_accounts
    check_sudo_configuration
    check_wheel_group
    check_single_user_mode
}

# Run firewall checks
run_firewall_checks() {
    log_section "Firewall and Network Checks"
    
    check_firewall_status
    check_iptables_rules
    check_ip6tables_rules
    check_network_forwarding
    check_source_routing
    check_icmp_redirects
    check_secure_redirects
    check_suspicious_packets
}

# Run kernel parameter checks
run_kernel_checks() {
    log_section "Kernel Parameter Checks"
    
    check_kernel_aslr
    check_kernel_dmesg
    check_kernel_kptr_restrict
    check_kernel_yama_ptrace
    check_kernel_core_dump
    check_kernel_syn_cookies
    check_kernel_exec_shield
    check_kernel_randomize_va_space
}

# Run service checks
run_service_checks() {
    log_section "Service and Daemon Checks"
    
    check_unnecessary_services
    check_telnet_service
    check_ftp_service
    check_nis_service
    check_rsh_service
    check_printing_service
    check_nfs_service
    check_x11_service
}

# Generate summary report
generate_summary() {
    local total=$((CHECKS_PASSED + CHECKS_FAILED + CHECKS_WARNING + CHECKS_SKIPPED))
    
    echo ""
    log_section "Audit Summary"
    echo ""
    printf "  %-25s %s\n" "Total Checks:" "${total}"
    printf "  ${GREEN}%-23s %s${NC}\n" "Passed:" "${CHECKS_PASSED}"
    printf "  ${RED}%-23s %s${NC}\n" "Failed:" "${CHECKS_FAILED}"
    printf "  ${YELLOW}%-23s %s${NC}\n" "Warnings:" "${CHECKS_WARNING}"
    printf "  %-25s %s\n" "Skipped:" "${CHECKS_SKIPPED}"
    echo ""
    
    if [[ ${CHECKS_FAILED} -gt 0 ]]; then
        local score=$(( (CHECKS_PASSED * 100) / (CHECKS_PASSED + CHECKS_FAILED) ))
        printf "  Security Score: ${RED}%d/100${NC}\n" "${score}"
    elif [[ ${CHECKS_WARNING} -gt 0 ]]; then
        local score=$(( (CHECKS_PASSED * 100) / total ))
        printf "  Security Score: ${YELLOW}%d/100${NC}\n" "${score}"
    else
        local score=100
        printf "  Security Score: ${GREEN}%d/100${NC}\n" "${score}"
    fi
    echo ""
}

# Main audit execution
run_audit() {
    local start_time
    start_time=$(date +%s)
    
    log_info "Starting security audit..."
    echo ""
    
    if [[ -n "${RUN_SECTION:-}" ]]; then
        case "${RUN_SECTION}" in
            ssh)
                run_ssh_checks
                ;;
            users)
                run_user_checks
                ;;
            firewall)
                run_firewall_checks
                ;;
            kernel)
                run_kernel_checks
                ;;
            services)
                run_service_checks
                ;;
            *)
                log_error "Unknown section: ${RUN_SECTION}"
                exit 1
                ;;
        esac
    else
        run_ssh_checks
        run_user_checks
        run_firewall_checks
        run_kernel_checks
        run_service_checks
    fi
    
    local end_time
    end_time=$(date +%s)
    local duration=$((end_time - start_time))
    
    echo ""
    log_info "Audit completed in ${duration} seconds"
    
    generate_summary
    
    # Generate report file
    generate_report "${OUTPUT_DIR}/audit_report_${TIMESTAMP}.txt"
    
    log_info "Report saved to: ${OUTPUT_DIR}/audit_report_${TIMESTAMP}.txt"
}

# Main entry point
main() {
    parse_args "$@"
    init_audit
    run_audit
    
    # Exit with appropriate code
    if [[ ${CHECKS_FAILED} -gt 0 ]]; then
        exit 1
    fi
    exit 0
}

# Run main function
main "$@"

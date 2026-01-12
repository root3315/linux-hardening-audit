#!/usr/bin/env bash
#
# Security check functions for Linux Hardening Audit
#

# ============================================
# SSH Configuration Checks
# ============================================

check_ssh_permit_root_login() {
    local ssh_config="/etc/ssh/sshd_config"
    local value=""

    if ! file_exists "${ssh_config}"; then
        log_skip "SSH PermitRootLogin" "sshd_config not found"
        return
    fi

    value=$(grep -E "^PermitRootLogin" "${ssh_config}" 2>/dev/null | awk '{print $2}')

    if [[ "${value}" == "no" ]]; then
        log_pass "SSH PermitRootLogin" "Root login is disabled"
    elif [[ "${value}" == "prohibit-password" ]]; then
        log_pass "SSH PermitRootLogin" "Root login restricted to key-based auth"
    elif [[ -z "${value}" ]]; then
        log_warn "SSH PermitRootLogin" "Not explicitly configured (defaults may apply)"
    else
        log_fail "SSH PermitRootLogin" "Current value: ${value}"
    fi
}

check_ssh_password_auth() {
    local ssh_config="/etc/ssh/sshd_config"
    local value=""

    if ! file_exists "${ssh_config}"; then
        log_skip "SSH PasswordAuthentication" "sshd_config not found"
        return
    fi

    value=$(grep -E "^PasswordAuthentication" "${ssh_config}" 2>/dev/null | awk '{print $2}')

    if [[ "${value}" == "no" ]]; then
        log_pass "SSH PasswordAuthentication" "Password auth is disabled"
    elif [[ "${value}" == "yes" ]]; then
        log_fail "SSH PasswordAuthentication" "Password auth is enabled"
    else
        log_warn "SSH PasswordAuthentication" "Not explicitly configured"
    fi
}

check_ssh_permit_empty_passwords() {
    local ssh_config="/etc/ssh/sshd_config"
    local value=""

    if ! file_exists "${ssh_config}"; then
        log_skip "SSH PermitEmptyPasswords" "sshd_config not found"
        return
    fi

    value=$(grep -E "^PermitEmptyPasswords" "${ssh_config}" 2>/dev/null | awk '{print $2}')

    if [[ "${value}" == "no" ]]; then
        log_pass "SSH PermitEmptyPasswords" "Empty passwords are disabled"
    elif [[ "${value}" == "yes" ]]; then
        log_fail "SSH PermitEmptyPasswords" "Empty passwords are allowed!"
    else
        log_warn "SSH PermitEmptyPasswords" "Not explicitly configured"
    fi
}

check_ssh_x11_forwarding() {
    local ssh_config="/etc/ssh/sshd_config"
    local value=""

    if ! file_exists "${ssh_config}"; then
        log_skip "SSH X11Forwarding" "sshd_config not found"
        return
    fi

    value=$(grep -E "^X11Forwarding" "${ssh_config}" 2>/dev/null | awk '{print $2}')

    if [[ "${value}" == "no" ]]; then
        log_pass "SSH X11Forwarding" "X11 forwarding is disabled"
    elif [[ "${value}" == "yes" ]]; then
        log_warn "SSH X11Forwarding" "X11 forwarding is enabled"
    else
        log_skip "SSH X11Forwarding" "Not configured"
    fi
}

check_ssh_max_auth_tries() {
    local ssh_config="/etc/ssh/sshd_config"
    local value=""

    if ! file_exists "${ssh_config}"; then
        log_skip "SSH MaxAuthTries" "sshd_config not found"
        return
    fi

    value=$(grep -E "^MaxAuthTries" "${ssh_config}" 2>/dev/null | awk '{print $2}')

    if [[ -n "${value}" && "${value}" -le 4 ]]; then
        log_pass "SSH MaxAuthTries" "Value: ${value}"
    elif [[ -n "${value}" ]]; then
        log_fail "SSH MaxAuthTries" "Value too high: ${value} (should be <= 4)"
    else
        log_warn "SSH MaxAuthTries" "Not configured"
    fi
}

check_ssh_protocol_version() {
    local ssh_config="/etc/ssh/sshd_config"
    local value=""

    if ! file_exists "${ssh_config}"; then
        log_skip "SSH Protocol" "sshd_config not found"
        return
    fi

    value=$(grep -E "^Protocol" "${ssh_config}" 2>/dev/null | awk '{print $2}')

    if [[ "${value}" == "2" ]]; then
        log_pass "SSH Protocol" "Using SSH Protocol 2"
    elif [[ "${value}" == "1" ]]; then
        log_fail "SSH Protocol" "Using insecure SSH Protocol 1!"
    elif [[ -z "${value}" ]]; then
        log_pass "SSH Protocol" "Default (Protocol 2 in modern SSH)"
    else
        log_warn "SSH Protocol" "Unknown value: ${value}"
    fi
}

check_ssh_host_keys() {
    local ssh_config="/etc/ssh/sshd_config"
    local key_files=()
    local found_keys=0

    if ! file_exists "${ssh_config}"; then
        log_skip "SSH Host Keys" "sshd_config not found"
        return
    fi

    while IFS= read -r line; do
        key_files+=("$line")
    done < <(grep -E "^HostKey" "${ssh_config}" 2>/dev/null | awk '{print $2}')

    for key_file in "${key_files[@]}"; do
        if [[ -f "${key_file}" ]]; then
            ((found_keys++))
        fi
    done

    if [[ ${found_keys} -gt 0 ]]; then
        log_pass "SSH Host Keys" "Found ${found_keys} host key(s)"
    else
        log_fail "SSH Host Keys" "No host keys configured"
    fi
}

check_ssh_banner() {
    local ssh_config="/etc/ssh/sshd_config"
    local banner=""

    if ! file_exists "${ssh_config}"; then
        log_skip "SSH Banner" "sshd_config not found"
        return
    fi

    banner=$(grep -E "^Banner" "${ssh_config}" 2>/dev/null | awk '{print $2}')

    if [[ -n "${banner}" && -f "${banner}" ]]; then
        log_pass "SSH Banner" "Banner configured: ${banner}"
    elif [[ -n "${banner}" ]]; then
        log_warn "SSH Banner" "Banner file not found: ${banner}"
    else
        log_warn "SSH Banner" "No banner configured"
    fi
}

# ============================================
# User Account Checks
# ============================================

check_root_password() {
    local shadow_file="/etc/shadow"

    if ! file_exists "${shadow_file}"; then
        log_skip "Root Password" "Cannot access /etc/shadow"
        return
    fi

    if ! [[ $EUID -eq 0 ]]; then
        log_skip "Root Password" "Requires root privileges"
        return
    fi

    local root_entry
    root_entry=$(grep "^root:" "${shadow_file}" 2>/dev/null | cut -d: -f2)

    if [[ "${root_entry}" == "!" || "${root_entry}" == "*" || "${root_entry}" == "!!" ]]; then
        log_pass "Root Password" "Root account is locked"
    elif [[ -z "${root_entry}" ]]; then
        log_fail "Root Password" "Root has no password set!"
    else
        log_warn "Root Password" "Root password is set (consider using sudo)"
    fi
}

check_uid_0_accounts() {
    local passwd_file="/etc/passwd"
    local uid_0_count=0
    local accounts=""

    if ! file_exists "${passwd_file}"; then
        log_skip "UID 0 Accounts" "/etc/passwd not found"
        return
    fi

    while IFS=: read -r user _ uid _; do
        if [[ "${uid}" == "0" ]]; then
            ((uid_0_count++))
            accounts="${accounts}${user} "
        fi
    done < "${passwd_file}"

    if [[ ${uid_0_count} -eq 1 ]]; then
        log_pass "UID 0 Accounts" "Only root has UID 0"
    else
        log_fail "UID 0 Accounts" "Multiple accounts with UID 0: ${accounts}"
    fi
}

check_empty_passwords() {
    local shadow_file="/etc/shadow"

    if ! file_exists "${shadow_file}"; then
        log_skip "Empty Passwords" "Cannot access /etc/shadow"
        return
    fi

    if ! [[ $EUID -eq 0 ]]; then
        log_skip "Empty Passwords" "Requires root privileges"
        return
    fi

    local empty_count=0
    while IFS=: read -r user pass _; do
        if [[ -z "${pass}" ]]; then
            ((empty_count++))
        fi
    done < "${shadow_file}"

    if [[ ${empty_count} -eq 0 ]]; then
        log_pass "Empty Passwords" "No accounts with empty passwords"
    else
        log_fail "Empty Passwords" "Found ${empty_count} account(s) with empty passwords"
    fi
}

check_password_aging() {
    local shadow_file="/etc/shadow"
    local max_days=""

    if ! file_exists "${shadow_file}"; then
        log_skip "Password Aging" "Cannot access /etc/shadow"
        return
    fi

    if ! [[ $EUID -eq 0 ]]; then
        log_skip "Password Aging" "Requires root privileges"
        return
    fi

    max_days=$(grep "^PASS_MAX_DAYS" "/etc/login.defs" 2>/dev/null | awk '{print $2}')

    if [[ -n "${max_days}" && "${max_days}" -le 90 ]]; then
        log_pass "Password Aging" "Max password age: ${max_days} days"
    elif [[ -n "${max_days}" ]]; then
        log_warn "Password Aging" "Max password age too long: ${max_days} days"
    else
        log_warn "Password Aging" "Not configured in login.defs"
    fi
}

check_inactive_accounts() {
    local passwd_file="/etc/passwd"
    local shadow_file="/etc/shadow"

    if ! file_exists "${passwd_file}"; then
        log_skip "Inactive Accounts" "/etc/passwd not found"
        return
    fi

    log_pass "Inactive Accounts" "Manual review recommended"
}

check_sudo_configuration() {
    local sudoers_file="/etc/sudoers"
    local sudoers_d="/etc/sudoers.d"

    if ! file_exists "${sudoers_file}"; then
        log_skip "Sudo Configuration" "sudoers file not found"
        return
    fi

    if ! [[ $EUID -eq 0 ]]; then
        log_skip "Sudo Configuration" "Requires root privileges"
        return
    fi

    local nopasswd_count=0
    nopasswd_count=$(grep -c "NOPASSWD" "${sudoers_file}" 2>/dev/null || echo "0")

    if [[ -d "${sudoers_d}" ]]; then
        nopasswd_count=$((nopasswd_count + $(grep -r -c "NOPASSWD" "${sudoers_d}" 2>/dev/null | awk -F: '{sum+=$2} END {print sum+0}')))
    fi

    if [[ ${nopasswd_count} -eq 0 ]]; then
        log_pass "Sudo Configuration" "No NOPASSWD entries found"
    else
        log_warn "Sudo Configuration" "Found ${nopasswd_count} NOPASSWD entry(ies)"
    fi
}

check_wheel_group() {
    local group_file="/etc/group"

    if ! file_exists "${group_file}"; then
        log_skip "Wheel Group" "/etc/group not found"
        return
    fi

    if grep -q "^wheel:" "${group_file}" 2>/dev/null; then
        log_pass "Wheel Group" "Wheel group exists"
    elif grep -q "^sudo:" "${group_file}" 2>/dev/null; then
        log_pass "Wheel Group" "Sudo group exists"
    else
        log_warn "Wheel Group" "No wheel/sudo group found"
    fi
}

check_single_user_mode() {
    local grub_config="/etc/default/grub"

    if ! file_exists "${grub_config}"; then
        log_skip "Single User Mode" "GRUB config not found"
        return
    fi

    if grep -q "init=/bin/bash\|init=/bin/sh" "${grub_config}" 2>/dev/null; then
        log_fail "Single User Mode" "Single user mode boot parameter detected!"
    else
        log_pass "Single User Mode" "No single user mode boot parameters"
    fi
}

# ============================================
# Firewall and Network Checks
# ============================================

check_firewall_status() {
    local fw_status="none"

    if command_exists "firewalld" && systemctl is-active --quiet firewalld 2>/dev/null; then
        fw_status="firewalld"
        log_pass "Firewall Status" "firewalld is active"
    elif command_exists "ufw" && ufw status 2>/dev/null | grep -q "Status: active"; then
        fw_status="ufw"
        log_pass "Firewall Status" "ufw is active"
    elif command_exists "iptables" && iptables -L -n 2>/dev/null | grep -q "Chain"; then
        fw_status="iptables"
        log_pass "Firewall Status" "iptables rules present"
    else
        log_warn "Firewall Status" "No active firewall detected"
    fi
}

check_iptables_rules() {
    if ! command_exists "iptables"; then
        log_skip "iptables Rules" "iptables not installed"
        return
    fi

    if ! [[ $EUID -eq 0 ]]; then
        log_skip "iptables Rules" "Requires root privileges"
        return
    fi

    local default_policy
    default_policy=$(iptables -L INPUT -n 2>/dev/null | head -1 | awk '{print $4}' | tr -d ')')

    if [[ "${default_policy}" == "DROP" || "${default_policy}" == "REJECT" ]]; then
        log_pass "iptables Rules" "Default INPUT policy is ${default_policy}"
    else
        log_warn "iptables Rules" "Default INPUT policy is ${default_policy:-unknown}"
    fi
}

check_ip6tables_rules() {
    if ! command_exists "ip6tables"; then
        log_skip "ip6tables Rules" "ip6tables not installed"
        return
    fi

    if ! [[ $EUID -eq 0 ]]; then
        log_skip "ip6tables Rules" "Requires root privileges"
        return
    fi

    local default_policy
    default_policy=$(ip6tables -L INPUT -n 2>/dev/null | head -1 | awk '{print $4}' | tr -d ')')

    if [[ "${default_policy}" == "DROP" || "${default_policy}" == "REJECT" ]]; then
        log_pass "ip6tables Rules" "Default INPUT policy is ${default_policy}"
    else
        log_warn "ip6tables Rules" "Default INPUT policy is ${default_policy:-unknown}"
    fi
}

check_network_forwarding() {
    local value
    value=$(get_kernel_param "net.ipv4.ip_forward")

    if [[ "${value}" == "0" ]]; then
        log_pass "Network Forwarding" "IP forwarding is disabled"
    elif [[ "${value}" == "1" ]]; then
        log_warn "Network Forwarding" "IP forwarding is enabled"
    else
        log_skip "Network Forwarding" "Unable to determine status"
    fi
}

check_source_routing() {
    local value
    value=$(get_kernel_param "net.ipv4.conf.all.accept_source_route")

    if [[ "${value}" == "0" ]]; then
        log_pass "Source Routing" "Source routing is disabled"
    elif [[ "${value}" == "1" ]]; then
        log_fail "Source Routing" "Source routing is enabled!"
    else
        log_skip "Source Routing" "Unable to determine status"
    fi
}

check_icmp_redirects() {
    local value
    value=$(get_kernel_param "net.ipv4.conf.all.accept_redirects")

    if [[ "${value}" == "0" ]]; then
        log_pass "ICMP Redirects" "ICMP redirects are disabled"
    elif [[ "${value}" == "1" ]]; then
        log_warn "ICMP Redirects" "ICMP redirects are enabled"
    else
        log_skip "ICMP Redirects" "Unable to determine status"
    fi
}

check_secure_redirects() {
    local value
    value=$(get_kernel_param "net.ipv4.conf.all.secure_redirects")

    if [[ "${value}" == "0" ]]; then
        log_pass "Secure Redirects" "Secure redirects are disabled"
    elif [[ "${value}" == "1" ]]; then
        log_warn "Secure Redirects" "Secure redirects are enabled"
    else
        log_skip "Secure Redirects" "Unable to determine status"
    fi
}

check_suspicious_packets() {
    local value
    value=$(get_kernel_param "net.ipv4.conf.all.log_martians")

    if [[ "${value}" == "1" ]]; then
        log_pass "Suspicious Packets" "Martian packet logging is enabled"
    elif [[ "${value}" == "0" ]]; then
        log_warn "Suspicious Packets" "Martian packet logging is disabled"
    else
        log_skip "Suspicious Packets" "Unable to determine status"
    fi
}

# ============================================
# Kernel Parameter Checks
# ============================================

check_kernel_aslr() {
    local value
    value=$(get_kernel_param "kernel.randomize_va_space")

    if [[ "${value}" == "2" ]]; then
        log_pass "Kernel ASLR" "Full ASLR enabled"
    elif [[ "${value}" == "1" ]]; then
        log_warn "Kernel ASLR" "Partial ASLR enabled"
    elif [[ "${value}" == "0" ]]; then
        log_fail "Kernel ASLR" "ASLR is disabled!"
    else
        log_skip "Kernel ASLR" "Unable to determine status"
    fi
}

check_kernel_dmesg() {
    local value
    value=$(get_kernel_param "kernel.dmesg_restrict")

    if [[ "${value}" == "1" ]]; then
        log_pass "Kernel dmesg" "dmesg is restricted"
    elif [[ "${value}" == "0" ]]; then
        log_warn "Kernel dmesg" "dmesg is accessible"
    else
        log_skip "Kernel dmesg" "Unable to determine status"
    fi
}

check_kernel_kptr_restrict() {
    local value
    value=$(get_kernel_param "kernel.kptr_restrict")

    if [[ "${value}" == "2" ]]; then
        log_pass "Kernel kptr_restrict" "Fully restricted"
    elif [[ "${value}" == "1" ]]; then
        log_pass "Kernel kptr_restrict" "Partially restricted"
    elif [[ "${value}" == "0" ]]; then
        log_warn "Kernel kptr_restrict" "Kernel pointers exposed"
    else
        log_skip "Kernel kptr_restrict" "Unable to determine status"
    fi
}

check_kernel_yama_ptrace() {
    local value
    value=$(get_kernel_param "kernel.yama.ptrace_scope")

    if [[ "${value}" == "1" || "${value}" == "2" || "${value}" == "3" ]]; then
        log_pass "Kernel Yama Ptrace" "Ptrace scope is restricted"
    elif [[ "${value}" == "0" ]]; then
        log_warn "Kernel Yama Ptrace" "Ptrace scope is unrestricted"
    else
        log_skip "Kernel Yama Ptrace" "Unable to determine status"
    fi
}

check_kernel_core_dump() {
    local value
    value=$(get_kernel_param "fs.suid_dumpable")

    if [[ "${value}" == "0" ]]; then
        log_pass "Kernel Core Dump" "Core dumps are disabled"
    elif [[ "${value}" == "1" ]]; then
        log_warn "Kernel Core Dump" "Core dumps enabled for setuid"
    elif [[ "${value}" == "2" ]]; then
        log_fail "Kernel Core Dump" "Core dumps to file enabled!"
    else
        log_skip "Kernel Core Dump" "Unable to determine status"
    fi
}

check_kernel_syn_cookies() {
    local value
    value=$(get_kernel_param "net.ipv4.tcp_syncookies")

    if [[ "${value}" == "1" ]]; then
        log_pass "Kernel SYN Cookies" "SYN cookies enabled"
    elif [[ "${value}" == "0" ]]; then
        log_warn "Kernel SYN Cookies" "SYN cookies disabled"
    else
        log_skip "Kernel SYN Cookies" "Unable to determine status"
    fi
}

check_kernel_exec_shield() {
    local value
    value=$(get_kernel_param "kernel.exec-shield")

    if [[ "${value}" == "1" ]]; then
        log_pass "Kernel Exec Shield" "Exec shield enabled"
    elif [[ "${value}" == "0" ]]; then
        log_warn "Kernel Exec Shield" "Exec shield disabled"
    else
        log_skip "Kernel Exec Shield" "Not available on this system"
    fi
}

check_kernel_randomize_va_space() {
    local value
    value=$(get_kernel_param "kernel.randomize_va_space")

    if [[ "${value}" == "2" ]]; then
        log_pass "Kernel randomize_va_space" "Full randomization enabled"
    else
        log_warn "Kernel randomize_va_space" "Value: ${value:-unknown}"
    fi
}

# ============================================
# Service and Daemon Checks
# ============================================

check_unnecessary_services() {
    local init_system
    init_system=$(get_init_system)

    log_pass "Unnecessary Services" "Manual review recommended (${init_system})"
}

check_telnet_service() {
    if command_exists "systemctl"; then
        if systemctl is-active --quiet telnetd 2>/dev/null; then
            log_fail "Telnet Service" "Telnet daemon is running!"
            return
        fi
    fi

    if command_exists "netstat" && netstat -tlnp 2>/dev/null | grep -q ":23 "; then
        log_fail "Telnet Service" "Telnet port (23) is listening"
        return
    fi

    log_pass "Telnet Service" "Telnet is not running"
}

check_ftp_service() {
    if command_exists "systemctl"; then
        if systemctl is-active --quiet vsftpd 2>/dev/null || \
           systemctl is-active --quiet proftpd 2>/dev/null || \
           systemctl is-active --quiet pure-ftpd 2>/dev/null; then
            log_warn "FTP Service" "FTP daemon is running (consider SFTP)"
            return
        fi
    fi

    if command_exists "netstat" && netstat -tlnp 2>/dev/null | grep -qE ":21 | :990 "; then
        log_warn "FTP Service" "FTP port (21) is listening"
        return
    fi

    log_pass "FTP Service" "FTP is not running"
}

check_nis_service() {
    if command_exists "systemctl"; then
        if systemctl is-active --quiet ypserv 2>/dev/null; then
            log_fail "NIS Service" "NIS server is running!"
            return
        fi
    fi

    if command_exists "rpcinfo" && rpcinfo -p 2>/dev/null | grep -q "ypserv"; then
        log_fail "NIS Service" "NIS service detected via RPC"
        return
    fi

    log_pass "NIS Service" "NIS is not running"
}

check_rsh_service() {
    local rsh_services=("rsh-server" "rshd")

    for service in "${rsh_services[@]}"; do
        if command_exists "systemctl" && systemctl is-active --quiet "${service}" 2>/dev/null; then
            log_fail "RSH Service" "${service} is running!"
            return
        fi
    done

    if command_exists "netstat" && netstat -tlnp 2>/dev/null | grep -q ":514 "; then
        log_fail "RSH Service" "RSH port (514) is listening"
        return
    fi

    log_pass "RSH Service" "RSH is not running"
}

check_printing_service() {
    if command_exists "systemctl"; then
        if systemctl is-active --quiet cups 2>/dev/null; then
            log_warn "Printing Service" "CUPS printing service is running"
            return
        fi
    fi

    log_pass "Printing Service" "Printing service is not running"
}

check_nfs_service() {
    if command_exists "systemctl"; then
        if systemctl is-active --quiet nfs-server 2>/dev/null || \
           systemctl is-active --quiet nfs-kernel-server 2>/dev/null; then
            log_warn "NFS Service" "NFS server is running"
            return
        fi
    fi

    if command_exists "exportfs" && exportfs 2>/dev/null | grep -qE "^/"; then
        log_warn "NFS Service" "NFS exports are configured"
        return
    fi

    log_pass "NFS Service" "NFS server is not running"
}

check_x11_service() {
    if [[ -n "${DISPLAY:-}" ]]; then
        log_warn "X11 Service" "X11 display is active"
        return
    fi

    if command_exists "systemctl" && systemctl is-active --quiet display-manager 2>/dev/null; then
        log_warn "X11 Service" "Display manager is running"
        return
    fi

    log_pass "X11 Service" "X11 is not running"
}

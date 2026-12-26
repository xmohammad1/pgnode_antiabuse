#!/bin/bash

# ==============================================================================
# Script Name: ufw_professional_setup.sh
# Description: UFW setup for Hetzner servers - blocks outbound traffic that
#              triggers NetScan / abuse reports
# ==============================================================================

GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
NC='\033[0m'

if [ "$EUID" -ne 0 ]; then
    echo -e "${RED}[!] Error: Please run this script with root privileges (sudo).${NC}"
    exit 1
fi

# ------------------------------ Settings --------------------------------------

ALLOWED_PORTS=(
    80 443 2096 8443 8080 62050 42538 2083 8880 2052 2082 2086 2095 2053 2087
)

# Blocked only on the public interface, so Docker bridges and Hetzner private
# networks / vSwitch keep working.
DENIED_OUTBOUND=(
    # --- Reserved / private (IANA special-purpose) ---
    "0.0.0.0/8"
    "10.0.0.0/8"
    "100.64.0.0/10"
    "169.254.0.0/16"
    "172.16.0.0/12"
    "192.0.0.0/24"
    "192.0.2.0/24"
    "192.88.99.0/24"
    "192.168.0.0/16"
    "198.18.0.0/15"
    "198.51.100.0/24"
    "203.0.113.0/24"
    "224.0.0.0/3"          # multicast + 240.0.0.0/4 + broadcast

    # --- Military (US DoD / UK MoD) ---
    "6.0.0.0/8"
    "7.0.0.0/8"
    "11.0.0.0/8"
    "21.0.0.0/8"
    "22.0.0.0/8"
    "25.0.0.0/8"
    "26.0.0.0/8"
    "28.0.0.0/8"
    "29.0.0.0/8"
    "30.0.0.0/8"
    "33.0.0.0/8"
    "55.0.0.0/8"
    "214.0.0.0/8"
    "215.0.0.0/8"

    # --- Malware sinkholes ---
    "85.17.70.58/32"
    "46.165.199.26/32"
    "216.218.185.162/32"
    "216.218.135.114/32"
    "184.105.192.2/32"
    "192.42.116.41/32"
    "192.42.119.41/32"
    "87.255.51.229/32"
    "193.166.255.170/31"
    "192.169.69.25/32"
    "176.31.62.76/32"
    "104.244.14.252/31"
)

DENIED_OUTBOUND_V6=(
    "fc00::/7"             # private (ULA)
    "2001:db8::/32"        # documentation
    "100::/64"             # discard
    "64:ff9b:1::/48"       # local-use NAT64
    "2002::/16"            # 6to4 (deprecated)
)

# Outbound destination ports that are mostly used by scanners and worms.
# Add 22 and 3389 if you still get brute-force reports; that also stops your
# users (and this server) from opening SSH / RDP connections to other hosts.
DENIED_OUT_PORTS_TCP="23,25,135,139,445,1433,2323,5555,7547"
DENIED_OUT_PORTS_UDP="137,138"

# ------------------------------ Detection -------------------------------------

WAN_IF=$(ip -4 route show default | grep -oP 'dev \K\S+' | head -n1)
[ -z "$WAN_IF" ] && WAN_IF=$(ip -6 route show default | grep -oP 'dev \K\S+' | head -n1)
if [ -z "$WAN_IF" ]; then
    echo -e "${RED}[!] Could not detect the public interface. Nothing was changed.${NC}"
    exit 1
fi
echo -e "${GREEN}[+] Public interface: $WAN_IF${NC}"

# Effective sshd config (includes sshd_config.d and several Port lines),
# plus the ports sshd / ssh.socket is really listening on.
mkdir -p /run/sshd
SSH_PORTS=$( {
    sshd -T 2>/dev/null | awk '$1 == "port" {print $2}'
    ss -Hltnp 2>/dev/null | grep '"sshd"' | awk '{print $4}' | grep -oE '[0-9]+$'
    if systemctl is-active --quiet ssh.socket 2>/dev/null; then
        systemctl show ssh.socket -p Listen | grep -oE ':[0-9]+ ' | tr -d ': '
    fi
} | grep -E '^[0-9]+$' | sort -un )
[ -z "$SSH_PORTS" ] && SSH_PORTS="22"
echo -e "${GREEN}[+] Detected SSH port(s): $(echo $SSH_PORTS)${NC}"

# ------------------------------ Rules -----------------------------------------

FAILED=0
rule() {
    if ! ufw "$@" > /dev/null; then
        echo -e "  ${RED}[!] Failed: ufw $*${NC}"
        FAILED=1
    fi
}

echo -e "${YELLOW}[*] Resetting previous UFW rules...${NC}"
ufw --force reset > /dev/null
ufw default deny incoming > /dev/null
ufw default allow outgoing > /dev/null

echo -e "${YELLOW}[*] Opening inbound ports...${NC}"
for port in $SSH_PORTS; do
    rule allow "$port/tcp"
done
if [ "$FAILED" -ne 0 ]; then
    echo -e "${RED}[!] SSH rule was not added. UFW stays disabled so you are not locked out.${NC}"
    exit 1
fi
for port in "${ALLOWED_PORTS[@]}"; do
    rule allow "$port"
done

echo -e "${YELLOW}[*] Blocking outbound traffic on $WAN_IF...${NC}"
# Keep DHCP lease renewal working (Hetzner Cloud uses a private DHCP address)
rule allow out on "$WAN_IF" proto udp from any port 68 to any port 67

# IPv6 rules only make sense (and only load) when the server has IPv6
if [ ! -d /proc/sys/net/ipv6 ] || ! grep -qi '^IPV6=yes' /etc/default/ufw; then
    DENIED_OUTBOUND_V6=()
fi

# "out" covers programs on this server, "route" covers forwarded VPN clients
for subnet in "${DENIED_OUTBOUND[@]}" "${DENIED_OUTBOUND_V6[@]}"; do
    rule reject out on "$WAN_IF" to "$subnet"
    rule route reject out on "$WAN_IF" to "$subnet"
done
for prefix in "" "route"; do
    rule $prefix reject out on "$WAN_IF" proto tcp to any port "$DENIED_OUT_PORTS_TCP"
    rule $prefix reject out on "$WAN_IF" proto udp to any port "$DENIED_OUT_PORTS_UDP"
done

# Docker accepts bridge traffic before UFW sees it, so containers need the same
# rules in DOCKER-USER. "ufw reset" restores after.rules, so this never piles up.
if command -v docker > /dev/null 2>&1; then
    {
        echo "*filter"
        echo ":DOCKER-USER - [0:0]"
        for subnet in "${DENIED_OUTBOUND[@]}"; do
            echo "-A DOCKER-USER -o $WAN_IF -d $subnet -m conntrack --ctstate NEW -j REJECT"
        done
        echo "-A DOCKER-USER -o $WAN_IF -p tcp -m multiport --dports $DENIED_OUT_PORTS_TCP -m conntrack --ctstate NEW -j REJECT"
        echo "-A DOCKER-USER -o $WAN_IF -p udp -m multiport --dports $DENIED_OUT_PORTS_UDP -m conntrack --ctstate NEW -j REJECT"
        echo "-A DOCKER-USER -j RETURN"
        echo "COMMIT"
    } >> /etc/ufw/after.rules
    echo -e "${GREEN}[+] Docker found: container rules added${NC}"
fi

ufw logging off > /dev/null
sed -i 's+/etc/ufw/sysctl.conf+/etc/sysctl.conf+gI' /etc/default/ufw

echo -e "${YELLOW}[*] Enabling UFW and applying changes...${NC}"
if ! ufw --force enable; then
    echo -e "${RED}[!] UFW could not be enabled.${NC}"
    exit 1
fi
systemctl enable ufw > /dev/null 2>&1

if [ "$FAILED" -ne 0 ]; then
    echo -e "${RED}[!] Enabled, but some rules failed. See the messages above.${NC}"
else
    echo -e "${GREEN}[+] Firewall configured and enabled successfully!${NC}"
fi
ufw status verbose

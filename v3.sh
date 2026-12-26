#!/bin/bash

# ==============================================================================
# Script Name: ufw_professional_setup.sh
# Description: UFW setup for PasarGuard nodes on Hetzner - blocks outbound
#              traffic that triggers NetScan / abuse reports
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

# Every inbound port of your cores must be listed here (Xray inbounds and the
# WireGuard listen port, e.g. "51820/udp").
ALLOWED_PORTS=(
    80 443 2096 8443 8080 42538 2083 8880 2052 2082 2086 2095 2053 2087
)

# IP address(es) of your PasarGuard panel. When set, the node ports accept
# connections only from these addresses. Empty = open to everyone.
# Example: PANEL_IPS=("1.2.3.4")
PANEL_IPS=()

# Blocked only on the public interface, so WireGuard, Docker bridges and Hetzner private
# networks / vSwitch keep working inside the server.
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

# SERVICE_PORT (panel connection) and API_PORT (optional pg-node service)
NODE_PORTS=$(cat /opt/*/.env 2>/dev/null \
    | grep -E '^[[:space:]]*(SERVICE_PORT|API_PORT)[[:space:]]*=' \
    | cut -d= -f2 | grep -oE '[0-9]+' | sort -un)
[ -z "$NODE_PORTS" ] && NODE_PORTS="62050"
echo -e "${GREEN}[+] Node port(s): $(echo $NODE_PORTS)${NC}"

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
for port in $NODE_PORTS; do
    if [ "${#PANEL_IPS[@]}" -eq 0 ]; then
        rule allow "$port/tcp"
    else
        for ip in "${PANEL_IPS[@]}"; do
            rule allow proto tcp from "$ip" to any port "$port"
        done
    fi
done

echo -e "${YELLOW}[*] Blocking outbound traffic on $WAN_IF...${NC}"
# Keep DHCP lease renewal working (Hetzner Cloud uses a private DHCP address)
rule allow out on "$WAN_IF" proto udp from any port 68 to any port 67

# IPv6 rules only make sense (and only load) when the server has IPv6
if [ ! -d /proc/sys/net/ipv6 ] || ! grep -qi '^IPV6=yes' /etc/default/ufw; then
    DENIED_OUTBOUND_V6=()
fi

# Layer 1 (UFW): programs on this server, including Xray. "reject" makes a
# blocked connection fail at once instead of hanging until it times out.
for subnet in "${DENIED_OUTBOUND[@]}" "${DENIED_OUTBOUND_V6[@]}"; do
    rule reject out on "$WAN_IF" to "$subnet"
done
rule reject out on "$WAN_IF" proto tcp to any port "$DENIED_OUT_PORTS_TCP"
rule reject out on "$WAN_IF" proto udp to any port "$DENIED_OUT_PORTS_UDP"

# Layer 2 (mangle POSTROUTING): everything that leaves the server, including
# forwarded WireGuard and Docker traffic. The node puts its own "accept" rules
# at the top of the FORWARD chain, so UFW route rules never see WireGuard users.
# UFW loads and removes this layer through after.init (boot, enable, disable).
build_layer2() {   # $1 = keep DHCP renewal (yes/no), the rest = subnets
    local dhcp="$1"; shift
    echo "*mangle"
    echo ":ABUSE-OUT - [0:0]"
    echo "-A ABUSE-OUT -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN"
    [ "$dhcp" = "yes" ] && echo "-A ABUSE-OUT -p udp --sport 68 --dport 67 -j RETURN"
    local subnet
    for subnet in "$@"; do
        echo "-A ABUSE-OUT -d $subnet -j DROP"
    done
    echo "-A ABUSE-OUT -p tcp -m multiport --dports $DENIED_OUT_PORTS_TCP -j DROP"
    echo "-A ABUSE-OUT -p udp -m multiport --dports $DENIED_OUT_PORTS_UDP -j DROP"
    echo "COMMIT"
}
build_layer2 yes "${DENIED_OUTBOUND[@]}" > /etc/ufw/abuse-out.v4
rm -f /etc/ufw/abuse-out.v6
if [ "${#DENIED_OUTBOUND_V6[@]}" -gt 0 ]; then
    build_layer2 no "${DENIED_OUTBOUND_V6[@]}" > /etc/ufw/abuse-out.v6
fi

cat > /etc/ufw/after.init <<EOF
#!/bin/sh
# Written by ufw_professional_setup.sh - called by UFW on start and stop
WAN_IF="$WAN_IF"
EOF
cat >> /etc/ufw/after.init <<'EOF'

remove() {
    while "$1" -w -t mangle -D POSTROUTING -o "$WAN_IF" -j ABUSE-OUT 2>/dev/null; do :; done
    "$1" -w -t mangle -F ABUSE-OUT 2>/dev/null
    "$1" -w -t mangle -X ABUSE-OUT 2>/dev/null
    return 0
}
load() {
    [ -s "$2" ] || return 0
    "$1-restore" -w -n < "$2" && "$1" -w -t mangle -I POSTROUTING -o "$WAN_IF" -j ABUSE-OUT
}

case "$1" in
start)
    remove iptables; remove ip6tables
    ret=0
    load iptables /etc/ufw/abuse-out.v4 || ret=1
    load ip6tables /etc/ufw/abuse-out.v6 || ret=1
    exit $ret
    ;;
stop|flush-all)
    remove iptables; remove ip6tables
    ;;
status)
    iptables -w -t mangle -vnL ABUSE-OUT
    ;;
esac
EOF
chmod 750 /etc/ufw/after.init

ufw logging off > /dev/null
sed -i 's+/etc/ufw/sysctl.conf+/etc/sysctl.conf+gI' /etc/default/ufw

echo -e "${YELLOW}[*] Enabling UFW and applying changes...${NC}"
if ! ufw --force enable; then
    echo -e "${RED}[!] UFW could not be enabled.${NC}"
    exit 1
fi
systemctl enable ufw > /dev/null 2>&1

if ! iptables -w -t mangle -S POSTROUTING 2>/dev/null | grep -q 'ABUSE-OUT'; then
    echo -e "${RED}[!] The second layer (/etc/ufw/after.init) was not loaded.${NC}"
    FAILED=1
fi

if [ "$FAILED" -ne 0 ]; then
    echo -e "${RED}[!] Enabled, but some rules failed. See the messages above.${NC}"
else
    echo -e "${GREEN}[+] Firewall configured and enabled successfully!${NC}"
fi
ufw status verbose

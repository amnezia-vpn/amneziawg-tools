#!/bin/bash
# SPDX-License-Identifier: GPL-2.0
#
# Copyright (C) 2015-2020 Jason A. Donenfeld <Jason@zx2c4.com>. All Rights Reserved.
#

set -e -o pipefail
shopt -s extglob
export LC_ALL=C

SELF="$(readlink -f "${BASH_SOURCE[0]}")"
export PATH="${SELF%/*}:$PATH"

WG_CONFIG=""
INTERFACE=""
ADDRESSES=( )
MTU=""
DNS=( )
DNS_SEARCH=( )
TABLE=""
PRE_UP=( )
POST_UP=( )
PRE_DOWN=( )
POST_DOWN=( )
SAVE_CONFIG=0
MULTI_PEER_KILL_SWITCH=0
HAVE_MULTI_PEER_KILL_SWITCH=0
KILL_SWITCH_MARK=""
KILL_SWITCH_PREF=""
DEFAULT_RULES=( )
MAIN_RULES=( )
DEFAULT_TABLE=""
PEER_SECTIONS=0
CONFIG_FILE=""
PROGRAM="${0##*/}"
ARGS=( "$@" )

cmd() {
	echo "[#] $*" >&2
	"$@"
}

die() {
	echo "$PROGRAM: $*" >&2
	exit 1
}

parse_options() {
	local interface_section=0 line key value stripped v
	CONFIG_FILE="$1"
	[[ $CONFIG_FILE =~ ^[a-zA-Z0-9_=+.-]{1,15}$ ]] && CONFIG_FILE="/etc/amnezia/amneziawg/$CONFIG_FILE.conf"
	[[ -e $CONFIG_FILE ]] || die "\`$CONFIG_FILE' does not exist"
	[[ $CONFIG_FILE =~ (^|/)([a-zA-Z0-9_=+.-]{1,15})\.conf$ ]] || die "The config file must be a valid interface name, followed by .conf"
	CONFIG_FILE="$(readlink -f "$CONFIG_FILE")"
	((($(stat -c '0%#a' "$CONFIG_FILE") & $(stat -c '0%#a' "${CONFIG_FILE%/*}") & 0007) == 0)) || echo "Warning: \`$CONFIG_FILE' is world accessible" >&2
	INTERFACE="${BASH_REMATCH[2]}"
	shopt -s nocasematch
	while read -r line || [[ -n $line ]]; do
		stripped="${line%%\#*}"
		key="${stripped%%=*}"; key="${key##*([[:space:]])}"; key="${key%%*([[:space:]])}"
		value="${stripped#*=}"; value="${value##*([[:space:]])}"; value="${value%%*([[:space:]])}"
		[[ $key == "["* ]] && interface_section=0
		[[ $key == "[Interface]" ]] && interface_section=1
		[[ $key == "[Peer]" ]] && ((++PEER_SECTIONS))
		if [[ $interface_section -eq 1 ]]; then
			case "$key" in
			Address) ADDRESSES+=( ${value//,/ } ); continue ;;
			MTU) MTU="$value"; continue ;;
			DNS) for v in ${value//,/ }; do
				[[ $v =~ (^[0-9.]+$)|(^.*:.*$) ]] && DNS+=( $v ) || DNS_SEARCH+=( $v )
			done; continue ;;
			Table) TABLE="$value"; continue ;;
			PreUp) PRE_UP+=( "$value" ); continue ;;
			PreDown) PRE_DOWN+=( "$value" ); continue ;;
			PostUp) POST_UP+=( "$value" ); continue ;;
			PostDown) POST_DOWN+=( "$value" ); continue ;;
			SaveConfig) read_bool SAVE_CONFIG "$value"; continue ;;
			MultiPeerKillSwitch)
				[[ $HAVE_MULTI_PEER_KILL_SWITCH -eq 0 ]] || die "Duplicate MultiPeerKillSwitch"
				read_bool MULTI_PEER_KILL_SWITCH "$value"
				HAVE_MULTI_PEER_KILL_SWITCH=1
				continue ;;
			esac
		fi
		WG_CONFIG+="$line"$'\n'
	done < "$CONFIG_FILE"
	shopt -u nocasematch
}

read_bool() {
	case "$2" in
	true) printf -v "$1" 1 ;;
	false) printf -v "$1" 0 ;;
	*) die "\`$2' is neither true nor false"
	esac
}

auto_su() {
	[[ $UID == 0 ]] || exec sudo -p "$PROGRAM must be run as root. Please enter the password for %u to continue: " -- "$BASH" -- "$SELF" "${ARGS[@]}"
}

add_if() {
	local ret
	if cmd ip link add "$INTERFACE" type amneziawg; then
		return 0
	else
		ret=$?
		[[ -e /sys/module/amneziawg ]] || ! command -v "${WG_QUICK_USERSPACE_IMPLEMENTATION:-amneziawg-go}" >/dev/null && exit $ret
		echo "[!] Missing WireGuard (Amnezia VPN) kernel module. Falling back to slow userspace implementation." >&2
		cmd "${WG_QUICK_USERSPACE_IMPLEMENTATION:-amneziawg-go}" "$INTERFACE"
	fi
}

del_if() {
	local table proto pref _
	if [[ -z $TABLE || $TABLE == auto ]] && get_fwmark table && [[ $(awg show "$INTERFACE" allowed-ips) =~ /0(\ |$'\n'|$) ]]; then
		for proto in -4 -6; do
			# add_default installs the main rule immediately before its lookup.
			read -r pref _ < <(ip "$proto" rule show not fwmark "$table" table "$table") || continue
			pref="${pref%:}"
			[[ $pref =~ ^[1-9][0-9]*$ ]] || die "Cannot determine rule priority"
			cmd ip "$proto" rule delete pref "$pref" not fwmark "$table" table "$table"
			cmd ip "$proto" rule delete pref "$((pref - 1))" table main suppress_prefixlength 0
		done
	fi
	cmd ip link delete dev "$INTERFACE"
}

add_addr() {
	local proto=-4
	[[ $1 == *:* ]] && proto=-6
	cmd ip $proto address add "$1" dev "$INTERFACE"
}

set_mtu_up() {
	local mtu=0 endpoint output
	if [[ -n $MTU ]]; then
		cmd ip link set mtu "$MTU" up dev "$INTERFACE"
		return
	fi
	while read -r _ endpoint; do
		[[ $endpoint =~ ^\[?([a-z0-9:.]+)\]?:[0-9]+$ ]] || continue
		output="$(ip route get "${BASH_REMATCH[1]}" || true)"
		[[ ( $output =~ mtu\ ([0-9]+) || ( $output =~ dev\ ([^ ]+) && $(ip link show dev "${BASH_REMATCH[1]}") =~ mtu\ ([0-9]+) ) ) && ${BASH_REMATCH[1]} -gt $mtu ]] && mtu="${BASH_REMATCH[1]}"
	done < <(awg show "$INTERFACE" endpoints)
	if [[ $mtu -eq 0 ]]; then
		read -r output < <(ip route show default || true) || true
		[[ ( $output =~ mtu\ ([0-9]+) || ( $output =~ dev\ ([^ ]+) && $(ip link show dev "${BASH_REMATCH[1]}") =~ mtu\ ([0-9]+) ) ) && ${BASH_REMATCH[1]} -gt $mtu ]] && mtu="${BASH_REMATCH[1]}"
	fi
	[[ $mtu -gt 0 ]] || mtu=1500
	cmd ip link set mtu $(( mtu - 80 )) up dev "$INTERFACE"
}

resolvconf_iface_prefix() {
	[[ -f /etc/resolvconf/interface-order ]] || return 0
	local iface
	while read -r iface; do
		[[ $iface =~ ^([A-Za-z0-9-]+)\*$ ]] || continue
		echo "${BASH_REMATCH[1]}." && return 0
	done < /etc/resolvconf/interface-order
}

HAVE_SET_DNS=0
set_dns() {
	[[ ${#DNS[@]} -gt 0 ]] || return 0
	{ printf 'nameserver %s\n' "${DNS[@]}"
	  [[ ${#DNS_SEARCH[@]} -eq 0 ]] || printf 'search %s\n' "${DNS_SEARCH[*]}"
	} | cmd resolvconf -a "$(resolvconf_iface_prefix)$INTERFACE" -m 0 -x
	HAVE_SET_DNS=1
}

unset_dns() {
	[[ ${#DNS[@]} -gt 0 ]] || return 0
	cmd resolvconf -d "$(resolvconf_iface_prefix)$INTERFACE" -f
}

add_route() {
	local proto=-4
	[[ $1 == *:* ]] && proto=-6
	[[ $TABLE != off ]] || return 0

	if [[ -n $TABLE && $TABLE != auto ]]; then
		cmd ip $proto route add "$1" dev "$INTERFACE" table "$TABLE"
	elif [[ $1 == */0 ]]; then
		add_default "$1"
	else
		[[ -n $(ip $proto route show dev "$INTERFACE" match "$1" 2>/dev/null) ]] || cmd ip $proto route add "$1" dev "$INTERFACE"
	fi
}

get_fwmark() {
	local fwmark
	fwmark="$(awg show "$INTERFACE" fwmark)" || return 1
	[[ -n $fwmark && $fwmark != off ]] || return 1
	printf -v "$1" "%d" "$fwmark"
	return 0
}

remove_firewall() {
	if type -p nft >/dev/null; then
		local table nftcmd
		while read -r table; do
			[[ $table == *" wg-quick-$INTERFACE" ]] && printf -v nftcmd '%sdelete %s\n' "$nftcmd" "$table"
		done < <(nft list tables 2>/dev/null)
		[[ -z $nftcmd ]] || cmd nft -f <(echo -n "$nftcmd")
	fi
	if type -p iptables >/dev/null; then
		local line iptables found restore
		for iptables in iptables ip6tables; do
			restore="" found=0
			while read -r line; do
				[[ $line == "*"* || $line == COMMIT || $line == "-A "*"-m comment --comment \"awg-quick(8) rule for $INTERFACE\""* ]] || continue
				[[ $line == "-A"* ]] && found=1
				printf -v restore '%s%s\n' "$restore" "${line/#-A/-D}"
			done < <($iptables-save 2>/dev/null)
			[[ $found -ne 1 ]] || echo -n "$restore" | cmd $iptables-restore -n
		done
	fi
}

# Reserve the same mark that add_default uses for the two policy routes.
ensure_fwmark() {
	local chosen
	if ! get_fwmark chosen; then
		chosen=51820
		while [[ -n $(ip -4 route show table $chosen 2>/dev/null) || -n $(ip -6 route show table $chosen 2>/dev/null) ]]; do
			((chosen++))
		done
		cmd awg set "$INTERFACE" fwmark "$chosen"
	fi
	printf -v "$1" "%d" "$chosen"
}

# Encode the already validated interface name in the table identifier.
# Never add to, flush, or replace a pre-existing table.
kill_switch_table() {
	printf 'awgks_'
	printf '%s' "$INTERFACE" | od -An -tx1 | tr -d ' \n'
}

# Allocate an unused priority pair before the regular policy rules.
# Refuse to share a routing table with other policy users.
kill_switch_priority() {
	local proto rules pref=32766 first
	for proto in -4 -6; do
		rules="$(ip -N "$proto" rule show)" || die "Cannot read policy rules"
		if [[ -n $(ip "$proto" route show table "$1" 2>/dev/null) ]] ||
		   awk -v t="$1" '{ for (i=1; i<NF; i++) if ($i=="lookup" && $(i+1)==t) found=1 } END { exit !found }' <<< "$rules"; then
			die "Routing table $1 is already in use"
		fi
		first="$(awk -F: '$1+0>0 { print $1+0; exit }' <<< "$rules")"
		[[ -z $first || $first -ge $pref ]] || pref=$first
	done
	[[ $pref -gt 2 ]] || die "No room for MultiPeerKillSwitch policy rules"
	KILL_SWITCH_PREF=$((pref - 2))
}

# A stopped userspace daemon may already have removed the TUN. Recover
# the mark and priorities from our rules, even if the profile was edited.
read_kill_switch() {
	local table tables rules
	type -p nft >/dev/null || return 1
	if ! tables="$(nft list tables 2>&1)"; then
		# A profile edited after up cannot tell us whether rules exist.
		[[ $tables == *"not supported"* ]] && return 1
		die "Cannot list nftables tables"
	fi
	table="$(kill_switch_table)"
	[[ $'\n'$tables$'\n' == *$'\n'"table inet $table"$'\n'* ]] || return 1
	rules="$(nft list table inet "$table")" || die "Cannot read $table"
	[[ $rules == *"chain awg_quick_output_v1 {"* ]] || die "Unknown table $table"
	[[ $rules =~ chain[[:space:]]awg_quick_input_v1_([1-9][0-9]*)_([1-9][0-9]*)[[:space:]] ]] || die "Unknown rules in $table"
	KILL_SWITCH_MARK="${BASH_REMATCH[1]}"
	KILL_SWITCH_PREF="${BASH_REMATCH[2]}"
	DEFAULT_TABLE="$KILL_SWITCH_MARK"
	DEFAULT_RULES=( -4 -6 )
	MAIN_RULES=( -4 -6 )
}

remove_default_rules() {
	local proto ret=0 lookup_pref=( ) main_pref=( )
	if [[ -n $KILL_SWITCH_PREF ]]; then
		lookup_pref=( pref "$((KILL_SWITCH_PREF + 1))" )
		main_pref=( pref "$KILL_SWITCH_PREF" )
	fi
	for proto in "${DEFAULT_RULES[@]}"; do
		cmd ip "$proto" rule delete "${lookup_pref[@]}" not fwmark "$DEFAULT_TABLE" table "$DEFAULT_TABLE" || ret=1
	done
	for proto in "${MAIN_RULES[@]}"; do
		cmd ip "$proto" rule delete "${main_pref[@]}" table main suppress_prefixlength 0 || ret=1
	done
	return "$ret"
}

remove_kill_switch() {
	cmd nft delete table inet "$(kill_switch_table)"
}

validate_kill_switch() {
	local routes count
	[[ -z $TABLE || $TABLE == auto ]] || die "MultiPeerKillSwitch requires automatic routing"
	type -p nft >/dev/null || die "MultiPeerKillSwitch requires nftables"
	routes="$(awg show "$INTERFACE" allowed-ips)" || die "Cannot read active peers"
	count="$(awk 'NF { n++ } END { print n+0 }' <<< "$routes")"
	[[ $count -ge 2 && $count -eq $PEER_SECTIONS ]] || die "MultiPeerKillSwitch requires at least two distinct peers"
	awk '{ for (i=2; i<=NF; i++) { if ($i=="0.0.0.0/0") v4=1; if ($i=="::/0") v6=1 } }
	     END { exit !(v4 && v6) }' <<< "$routes" || die "MultiPeerKillSwitch requires both default routes"
}

install_kill_switch() {
	local port mark table dns family dns_rules=""
	table="$(kill_switch_table)"
	port="$(awg show "$INTERFACE" listen-port)"
	[[ $port =~ ^[1-9][0-9]{0,4}$ && $port -le 65535 ]] || die "Missing AWG listen port"
	ensure_fwmark mark
	[[ $mark -gt 0 ]] || die "Missing AWG firewall mark"
	kill_switch_priority "$mark"
	for dns in "${DNS[@]}"; do
		if [[ $dns =~ ^[0-9.]+$ ]]; then
			family=ip
		elif [[ $dns =~ ^[a-fA-F0-9:.]+$ && $dns == *:* ]]; then
			family=ip6
		else
			die "MultiPeerKillSwitch requires numeric DNS addresses"
		fi
		printf -v dns_rules '%soifname "%s" %s daddr %s meta l4proto { tcp, udp } th dport 53 accept\n' "$dns_rules" "$INTERFACE" "$family" "$dns"
	done
	if [[ -n $dns_rules ]]; then
		dns_rules+="meta l4proto { tcp, udp } th dport 53 drop"
	fi
	# Add both address families and directions in a single nft transaction.
	# Keep local resolver stubs reachable. Their upstream packets still pass
	# through the output hook and cannot use a physical interface directly.
	cmd nft -f - <<-EOF
	create table inet $table
	add chain inet $table awg_quick_output_v1 { type filter hook output priority filter; policy drop; }
	add chain inet $table awg_quick_input_v1_${mark}_$KILL_SWITCH_PREF { type filter hook input priority filter; policy drop; }
	table inet $table {
		chain awg_quick_output_v1 {
			oifname "lo" accept
			meta mark $mark udp sport $port accept
			$dns_rules
			oifname "$INTERFACE" accept
			meta nfproto ipv4 udp sport 68 udp dport 67 accept
			meta nfproto ipv6 udp sport 546 udp dport 547 accept
			ip6 hoplimit 255 icmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert } accept
		}
		chain awg_quick_input_v1_${mark}_$KILL_SWITCH_PREF {
			iifname { "lo", "$INTERFACE" } accept
			udp dport $port accept
			meta nfproto ipv4 udp sport 67 udp dport 68 accept
			meta nfproto ipv6 udp sport 547 udp dport 546 accept
			ip6 hoplimit 255 icmpv6 type { nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept
			meta l4proto { icmp, ipv6-icmp } ct state related accept
		}
	}
	EOF
	KILL_SWITCH_MARK="$mark"
}

HAVE_SET_FIREWALL=0
add_default() {
	local table line
	ensure_fwmark table
	local proto=-4 iptables=iptables pf=ip
	[[ $1 == *:* ]] && proto=-6 iptables=ip6tables pf=ip6
	local lookup_pref=( ) main_pref=( )
	if [[ -n $KILL_SWITCH_MARK ]]; then
		lookup_pref=( pref "$((KILL_SWITCH_PREF + 1))" )
		main_pref=( pref "$KILL_SWITCH_PREF" )
	fi
	DEFAULT_TABLE="$table"
	cmd ip "$proto" rule add "${lookup_pref[@]}" not fwmark "$table" table "$table"
	DEFAULT_RULES+=( "$proto" )
	cmd ip "$proto" rule add "${main_pref[@]}" table main suppress_prefixlength 0
	MAIN_RULES+=( "$proto" )
	cmd ip $proto route add "$1" dev "$INTERFACE" table $table

	local marker="-m comment --comment \"awg-quick(8) rule for $INTERFACE\"" restore=$'*raw\n' nftable="wg-quick-$INTERFACE" nftcmd
	printf -v nftcmd '%sadd table %s %s\n' "$nftcmd" "$pf" "$nftable"
	printf -v nftcmd '%sadd chain %s %s preraw { type filter hook prerouting priority -300; }\n' "$nftcmd" "$pf" "$nftable"
	printf -v nftcmd '%sadd chain %s %s premangle { type filter hook prerouting priority -150; }\n' "$nftcmd" "$pf" "$nftable"
	printf -v nftcmd '%sadd chain %s %s postmangle { type filter hook postrouting priority -150; }\n' "$nftcmd" "$pf" "$nftable"
	while read -r line; do
		[[ $line =~ .*inet6?\ ([0-9a-f:.]+)/[0-9]+.* ]] || continue
		printf -v restore '%s-I PREROUTING ! -i %s -d %s -m addrtype ! --src-type LOCAL -j DROP %s\n' "$restore" "$INTERFACE" "${BASH_REMATCH[1]}" "$marker"
		printf -v nftcmd '%sadd rule %s %s preraw iifname != "%s" %s daddr %s fib saddr type != local drop\n' "$nftcmd" "$pf" "$nftable" "$INTERFACE" "$pf" "${BASH_REMATCH[1]}"
	done < <(ip -o $proto addr show dev "$INTERFACE" 2>/dev/null)
	printf -v restore '%sCOMMIT\n*mangle\n-I POSTROUTING -m mark --mark %d -p udp -j CONNMARK --save-mark %s\n-I PREROUTING -p udp -j CONNMARK --restore-mark %s\nCOMMIT\n' "$restore" $table "$marker" "$marker"
	printf -v nftcmd '%sadd rule %s %s postmangle meta l4proto udp mark %d ct mark set mark \n' "$nftcmd" "$pf" "$nftable" $table
	printf -v nftcmd '%sadd rule %s %s premangle meta l4proto udp meta mark set ct mark \n' "$nftcmd" "$pf" "$nftable"
	[[ $proto == -4 ]] && cmd sysctl -q net.ipv4.conf.all.src_valid_mark=1
	if type -p nft >/dev/null; then
		cmd nft -f <(echo -n "$nftcmd")
	else
		echo -n "$restore" | cmd $iptables-restore -n
	fi
	HAVE_SET_FIREWALL=1
	return 0
}

set_config() {
	cmd awg setconf "$INTERFACE" <(echo "$WG_CONFIG")
}

save_config() {
	local old_umask new_config current_config address cmd
	[[ $(ip -all -brief address show dev "$INTERFACE") =~ ^$INTERFACE\ +\ [A-Z]+\ +(.+)$ ]] || true
	new_config=$'[Interface]\n'
	for address in ${BASH_REMATCH[1]}; do
		new_config+="Address = $address"$'\n'
	done
	while read -r address; do
		[[ $address =~ ^nameserver\ ([a-zA-Z0-9_=+:%.-]+)$ ]] && new_config+="DNS = ${BASH_REMATCH[1]}"$'\n'
	done < <(resolvconf -l "$(resolvconf_iface_prefix)$INTERFACE" 2>/dev/null || cat "/etc/resolvconf/run/interface/$(resolvconf_iface_prefix)$INTERFACE" 2>/dev/null)
	[[ -n $MTU && $(ip link show dev "$INTERFACE") =~ mtu\ ([0-9]+) ]] && new_config+="MTU = ${BASH_REMATCH[1]}"$'\n'
	[[ -n $TABLE ]] && new_config+="Table = $TABLE"$'\n'
	if [[ $HAVE_MULTI_PEER_KILL_SWITCH -eq 1 ]]; then
		if [[ $MULTI_PEER_KILL_SWITCH -eq 1 ]]; then
			new_config+=$'MultiPeerKillSwitch = true\n'
		else
			new_config+=$'MultiPeerKillSwitch = false\n'
		fi
	fi
	[[ $SAVE_CONFIG -eq 0 ]] || new_config+=$'SaveConfig = true\n'
	for cmd in "${PRE_UP[@]}"; do
		new_config+="PreUp = $cmd"$'\n'
	done
	for cmd in "${POST_UP[@]}"; do
		new_config+="PostUp = $cmd"$'\n'
	done
	for cmd in "${PRE_DOWN[@]}"; do
		new_config+="PreDown = $cmd"$'\n'
	done
	for cmd in "${POST_DOWN[@]}"; do
		new_config+="PostDown = $cmd"$'\n'
	done
	old_umask="$(umask)"
	umask 077
	current_config="$(cmd awg showconf "$INTERFACE")"
	trap 'rm -f "$CONFIG_FILE.tmp"; exit' INT TERM EXIT
	echo "${current_config/\[Interface\]$'\n'/$new_config}" > "$CONFIG_FILE.tmp" || die "Could not write configuration file"
	sync "$CONFIG_FILE.tmp"
	mv "$CONFIG_FILE.tmp" "$CONFIG_FILE" || die "Could not move configuration file"
	trap - INT TERM EXIT
	umask "$old_umask"
}

execute_hooks() {
	local hook
	for hook in "$@"; do
		hook="${hook//%i/$INTERFACE}"
		echo "[#] $hook" >&2
		(eval "$hook")
	done
}

cmd_usage() {
	cat >&2 <<-_EOF
	Usage: $PROGRAM [ up | down | save | strip ] [ CONFIG_FILE | INTERFACE ]

	  CONFIG_FILE is a configuration file, whose filename is the interface name
	  followed by \`.conf'. Otherwise, INTERFACE is an interface name, with
	  configuration found at /etc/amnezia/INTERFACE.conf. It is to be readable
	  by awg(8)'s \`setconf' sub-command, with the exception of the following additions
	  to the [Interface] section, which are handled by $PROGRAM:

	  - Address: may be specified one or more times and contains one or more
	    IP addresses (with an optional CIDR mask) to be set for the interface.
	  - DNS: an optional DNS server to use while the device is up.
	  - MTU: an optional MTU for the interface; if unspecified, auto-calculated.
	  - Table: an optional routing table to which routes will be added; if
	    unspecified or \`auto', the default table is used. If \`off', no routes
	    are added.
	  - PreUp, PostUp, PreDown, PostDown: script snippets which will be executed
	    by bash(1) at the corresponding phases of the link, most commonly used
	    to configure DNS. The string \`%i' is expanded to INTERFACE.
	  - MultiPeerKillSwitch: if true, require two or more peers, both default
	    routes and nftables. Restricts the whole host, including LAN access.
	  - SaveConfig: if set to \`true', the configuration is saved from the current
	    state of the interface upon shutdown.

	See awg-quick(8) for more info and examples.
	_EOF
}

# Run every cleanup step even if a hook, DNS helper or device has failed.
# Only remove the policy rules actually added by this attempt.
rollback_up() {
	local status=$? failed=0
	trap - EXIT
	trap '' INT TERM
	if [[ $HAVE_SET_DNS -eq 1 ]]; then
		unset_dns || failed=1
	fi
	if [[ $HAVE_SET_FIREWALL -eq 1 ]]; then
		remove_firewall || failed=1
	fi
	remove_default_rules || failed=1
	if ip link show dev "$INTERFACE" >/dev/null 2>&1; then
		cmd ip link delete dev "$INTERFACE" || failed=1
	fi
	if [[ -n $KILL_SWITCH_MARK ]]; then
		remove_kill_switch || failed=1
	fi
	[[ $failed -eq 0 ]] || echo "$PROGRAM: incomplete rollback for $INTERFACE" >&2
	exit "$status"
}

cmd_up() {
	local i interrupted=0 routes
	[[ -z $(ip link show dev "$INTERFACE" 2>/dev/null) ]] || die "\`$INTERFACE' already exists"
	# A signal can arrive between a successful command and its bookkeeping.
	# Defer exit until the current step has recorded the resources it owns.
	trap 'interrupted=1' INT TERM
	add_if
	trap rollback_up EXIT
	[[ $interrupted -eq 0 ]] || exit 1
	execute_hooks "${PRE_UP[@]}"
	set_config
	[[ $MULTI_PEER_KILL_SWITCH -eq 0 ]] || validate_kill_switch
	for i in "${ADDRESSES[@]}"; do
		add_addr "$i"
	done
	set_mtu_up
	[[ $MULTI_PEER_KILL_SWITCH -eq 0 ]] || install_kill_switch
	[[ $interrupted -eq 0 ]] || exit 1
	set_dns
	routes="$(awg show "$INTERFACE" allowed-ips)" || die "Cannot read active routes"
	for i in $(while read -r _ i; do for i in $i; do [[ $i =~ ^[0-9a-z:.]+/[0-9]+$ ]] && echo "$i"; done; done <<< "$routes" | sort -nr -k 2 -t /); do
		add_route "$i"
		[[ $interrupted -eq 0 ]] || exit 1
	done
	trap 'exit 1' INT TERM
	[[ $interrupted -eq 0 ]] || exit 1
	if [[ -n $KILL_SWITCH_MARK && ${#DEFAULT_RULES[@]} -ne 2 ]]; then
		die "Missing MultiPeerKillSwitch default routes"
	fi
	execute_hooks "${POST_UP[@]}"
	trap - INT TERM EXIT
}

cmd_down() {
	local present=0 failed=0
	# Use the running state, not the next configuration on disk.
	read_kill_switch || true
	if [[ " $(awg show interfaces) " == *" $INTERFACE "* ]]; then
		present=1
		execute_hooks "${PRE_DOWN[@]}"
		[[ $SAVE_CONFIG -eq 0 ]] || save_config
	elif [[ -z $KILL_SWITCH_MARK || -n $(ip link show dev "$INTERFACE" 2>/dev/null) ]]; then
		die "\`$INTERFACE' is not a WireGuard interface"
	fi
	if [[ -n $KILL_SWITCH_MARK ]]; then
		remove_default_rules || failed=1
		if [[ $present -eq 1 ]]; then
			cmd ip link delete dev "$INTERFACE"
		fi
	else
		del_if
	fi
	unset_dns || true
	remove_firewall || true
	[[ -z $KILL_SWITCH_MARK ]] || remove_kill_switch
	execute_hooks "${POST_DOWN[@]}"
	[[ $failed -eq 0 ]] || die "Could not remove all policy rules for $INTERFACE"
}

cmd_save() {
	[[ " $(awg show interfaces) " == *" $INTERFACE "* ]] || die "\`$INTERFACE' is not a WireGuard interface"
	save_config
}

cmd_strip() {
	if [[ $MULTI_PEER_KILL_SWITCH -eq 1 ]] || { [[ $UID == 0 ]] && read_kill_switch; }; then
		die "strip cannot enforce MultiPeerKillSwitch; restart using awg-quick down and up"
	fi
	echo "$WG_CONFIG"
}

# ~~ function override insertion point ~~

if [[ $# -eq 1 && ( $1 == --help || $1 == -h || $1 == help ) ]]; then
	cmd_usage
elif [[ $# -eq 2 && $1 == up ]]; then
	auto_su
	parse_options "$2"
	cmd_up
elif [[ $# -eq 2 && $1 == down ]]; then
	auto_su
	parse_options "$2"
	cmd_down
elif [[ $# -eq 2 && $1 == save ]]; then
	auto_su
	parse_options "$2"
	cmd_save
elif [[ $# -eq 2 && $1 == strip ]]; then
	auto_su
	parse_options "$2"
	cmd_strip
else
	cmd_usage
	exit 1
fi

exit 0

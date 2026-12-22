#!/bin/bash
# SPDX-License-Identifier: GPL-2.0
# Run as root with the awg and awg-quick under test in PATH.
set -e -o pipefail
if [[ $1 != inside ]]; then
	export PARENT_NETNS="$(readlink /proc/self/ns/net)"
	export PARENT_MNTNS="$(readlink /proc/self/ns/mnt)"
	exec unshare -nmpf --mount-proc --propagation private bash "$0" inside
fi
[[ $$ == 1 && -n $PARENT_NETNS && -n $PARENT_MNTNS ]]
[[ $(readlink /proc/self/ns/net) != "$PARENT_NETNS" && $(readlink /proc/self/ns/mnt) != "$PARENT_MNTNS" ]]
mount -t tmpfs -o mode=700 tmpfs /run
cd /run
umask 077
export PATH="/run:$PATH"
cat > resolvconf <<'EOF'
#!/bin/bash
if [[ $1 == -a ]]; then cat >/dev/null; fi
if [[ $1 == "$FAIL_DNS" ]]; then touch /run/dns-failed; exit 71; fi
EOF
chmod +x resolvconf
cat > ks.conf <<EOF
[Interface]
PrivateKey = $(awg genkey)
Address = 10.77.0.1/32
DNS = 10.77.0.2
FwMark = 4242
PostDown = touch /run/stopped
[Peer]
PublicKey = $(awg genkey | awg pubkey)
AllowedIPs = 0.0.0.0/0, ::/0
[Peer]
PublicKey = $(awg genkey | awg pubkey)
AllowedIPs = 198.18.0.0/15
EOF

state() {
	ip -4 rule show
	ip -6 rule show
	nft list tables
}
check_down() {
	if ip link show ks &>/dev/null; then exit 1; fi
	[[ $(state) == "$before" ]]
}

before="$(state)"
awg-quick up /run/ks.conf
sed -i '1a MultiPeerKillSwitch = true' ks.conf
awg-quick down /run/ks.conf
check_down
[[ -e stopped ]]
awg-quick up /run/ks.conf
if awg-quick strip /run/ks.conf >/dev/null; then exit 1; fi
sed -i 's/MultiPeerKillSwitch = true/MultiPeerKillSwitch = false/' ks.conf
awg-quick down /run/ks.conf
check_down

sed -i 's/MultiPeerKillSwitch = false/MultiPeerKillSwitch = true/; 1a PostUp = false' ks.conf
if FAIL_DNS=-d awg-quick up /run/ks.conf; then exit 1; else [[ $? == 1 ]]; fi
[[ -e dns-failed ]]
check_down
rm dns-failed
if FAIL_DNS=-a awg-quick up /run/ks.conf; then exit 1; else [[ $? == 71 ]]; fi
[[ -e dns-failed ]]
check_down
rm dns-failed
ip -4 rule add pref 201 not fwmark 4242 table 4242
ip -4 rule add pref 200 table main suppress_prefixlength 0
before="$(state)"
if FAIL_DNS=-a awg-quick up /run/ks.conf; then exit 1; fi
[[ ! -e dns-failed ]]
check_down
echo 'Kill switch lifecycle OK'

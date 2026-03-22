# goodtwin

your WiFi stays on while your router doesn't

## what is this

you need to take your router offline - firmware dump, UART, soldering, whatever. problem is, everyone in the house loses internet and you get yelled at.

goodtwin spins up temporary replacement access points with the same network names and passwords. devices reconnect automatically, internet routes through your phone hotspot, nobody notices. when you're done, ctrl+c and everything goes back to normal.

not an evil twin - the good twin.

## features

- interactive setup wizard - detects adapters, assigns roles, picks channels
- dual-band support (5 GHz + 2.4 GHz on separate adapters)
- VIF mode for dual SSID on a single adapter
- WPA2-PSK access points via hostapd
- DHCP + DNS via dnsmasq
- iptables NAT routing through any uplink interface
- live terminal dashboard (clients, bandwidth, DNS queries, signal strength)
- web dashboard on port 7372 (dark theme, mobile-friendly, live updates via SSE)
- optional pcap capture with tcpdump
- broken driver detection (RTL8821AU/RTL8812AU flagged automatically)
- clean shutdown - ctrl+c kills everything, restores all interfaces

## requirements

- linux (tested on kali)
- python 3.7+
- hostapd, dnsmasq, tcpdump, iptables, iw
- wireless interfaces (uplink + AP adapters)

```bash
sudo apt install hostapd
```

## usage

```bash
# interactive wizard - detects your adapters and walks you through setup
sudo python3 goodtwin.py

# full CLI automation
sudo python3 goodtwin.py --uplink wlan0 --ap-5g wlan1 --ssid-5g Home_5G \
    --ap-2g wlan2 --ssid-2g Home_2G --password YourWiFiPass

# single band with pcap capture
sudo python3 goodtwin.py --uplink wlan0 --ap-5g wlan1 --ssid-5g Home_5G \
    --password YourPass --pcap

# VIF mode - two SSIDs on one adapter (same band/channel)
sudo python3 goodtwin.py --uplink wlan0 --ap-5g wlan1 --ssid-5g Home_5G \
    --password YourPass --vif

# no terminal dashboard, just web UI
sudo python3 goodtwin.py --no-monitor
```

## options

| flag | description | default |
|---|---|---|
| `--uplink IFACE` | interface for internet (hotspot) | interactive |
| `--ap-5g IFACE` | interface for 5 GHz AP | auto-detect |
| `--ap-2g IFACE` | interface for 2.4 GHz AP | auto-detect |
| `--ssid-5g SSID` | 5 GHz network name | interactive |
| `--ssid-2g SSID` | 2.4 GHz network name | interactive |
| `--password PASS` | WPA2 password (8-63 chars) | interactive |
| `--channel-5g CH` | 5 GHz channel | 36 |
| `--channel-2g CH` | 2.4 GHz channel | 1 |
| `--country CC` | regulatory domain | auto |
| `--vif` | dual SSID on one adapter via VIF | off |
| `--no-monitor` | disable terminal dashboard | on |
| `--no-web` | disable web dashboard | on |
| `--web-port PORT` | web dashboard port | 7372 |
| `--pcap [DIR]` | enable packet capture | off |
| `--no-dns-log` | disable DNS query logging | on |
| `--dns SERVERS` | upstream DNS servers | 8.8.8.8,1.1.1.1 |

## how it works

1. **adapter detection** - scans `iw phy` for bands, channels, AP support, VIF capabilities. flags drivers known to be broken (RTL8821AU, RTL8812AU)
2. **hostapd** - runs one instance per AP interface with WPA2-PSK
3. **dnsmasq** - DHCP + DNS per AP on isolated subnets (192.168.10.x, 192.168.11.x)
4. **iptables NAT** - masquerade through the uplink interface, custom chains for clean teardown
5. **monitoring** - polls `iw station dump` for clients, reads dnsmasq lease files and DNS logs, tracks bandwidth via `/sys/class/net/*/statistics/`
6. **dashboards** - terminal (ANSI) and web (SSE + dark UI on port 7372) both consume the same monitor data

## known limitations

- VIF on single-channel radios gives two SSIDs on the **same** band/channel, not true dual-band - one radio physically cannot do two frequencies
- RTL8821AU/RTL8812AU out-of-tree drivers report AP support but fail with hostapd (`nl80211` auth not implemented)
- hostapd `bss=` multi-BSS doesn't work on mt76 USB adapters - manual VIF + separate hostapd processes used instead
- web dashboard binds `0.0.0.0` - don't run on untrusted networks

## license

GPL v3 - see LICENSE file.

made by [Tymbark7372](https://github.com/Tymbark7372)

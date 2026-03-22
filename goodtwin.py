#!/usr/bin/env python3
"""goodtwin - temporary ap replacement with traffic monitoring

spins up replacement APs so devices stay connected while your router
is offline. internet routes through phone hotspot.

requires: hostapd, dnsmasq, tcpdump, iptables, iw
must run as root.
"""

import argparse
import atexit
import json
import os
import re
import signal
import subprocess
import sys
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from pathlib import Path
from typing import Dict, List, Optional, Tuple

# === constants ================================================

VERSION = '1.0'
WORK_DIR = Path('/tmp/goodtwin')

# colors
W  = '\033[0m'
R  = '\033[91m'
G  = '\033[92m'
Y  = '\033[93m'
B  = '\033[94m'
M  = '\033[95m'
Cy = '\033[96m'
BOLD = '\033[1m'
DIM  = '\033[2m'

DRIVER_NAMES = {
    'rtw89_8852be': 'RTL8852BE',  'rtw89_8852ce': 'RTL8852CE',
    'mt76x2u': 'MT7612U',        'mt76x0u': 'MT7610U',
    '88XXau': 'RTL8821AU',       'rtl8812au': 'RTL8812AU',
    'rtl88x2bu': 'RTL8822BU',    'rtl8xxxu': 'RTL8xxxU',
    'ath9k_htc': 'AR9271',       'ath10k_pci': 'QCA9880',
    'iwlwifi': 'Intel WiFi',     'brcmfmac': 'BCM43xx',
    'rtw88_8822ce': 'RTL8822CE',  'rtw88_8821ce': 'RTL8821CE',
    'mt7921e': 'MT7921',         'mt7921u': 'MT7921U',
}

# drivers that claim AP support but actually fail with hostapd
AP_BROKEN_DRIVERS = {
    '88XXau', 'rtl8812au', 'rtl88xxau',   # out-of-tree Realtek 8811/8812/8821AU
    'rtl8xxxu',                            # in-kernel Realtek USB (limited)
}

# === output helpers ============================================

def info(m):    print(f'  {B}[{W}*{B}]{W} {m}')
def ok(m):     print(f'  {G}[{W}+{G}]{W} {m}')
def warn(m):   print(f'  {Y}[{W}!{Y}]{W} {m}')
def err(m):    print(f'  {R}[{W}✗{R}]{W} {m}')

def ask(prompt, default=None):
    """prompt with optional default."""
    d = f' [{Cy}{default}{W}]' if default is not None else ''
    try:
        val = input(f'  {M}[{W}?{M}]{W} {prompt}{d}: ').strip()
        return val if val else (str(default) if default is not None else '')
    except (KeyboardInterrupt, EOFError):
        print()
        raise KeyboardInterrupt

def ask_pass(prompt):
    """password prompt (visible so user can verify it matches router)."""
    return ask(prompt)

def banner():
    print(f'''
  {G}{BOLD}GoodTwin{W} {DIM}v{VERSION}{W} - Temporary AP Replacement Tool
  {DIM}Keep devices connected while your router is offline{W}
  {DIM}{"-" * 52}{W}
''')

# === utilities =================================================

def run(cmd, check=False, input_data=None, timeout=30):
    """run a command, return CompletedProcess."""
    try:
        r = subprocess.run(
            cmd, capture_output=True, text=True,
            timeout=timeout, input=input_data
        )
        if check and r.returncode != 0:
            raise subprocess.CalledProcessError(
                r.returncode, cmd, r.stdout, r.stderr
            )
        return r
    except FileNotFoundError:
        return subprocess.CompletedProcess(cmd, 127, '', f'{cmd[0]}: not found')
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(cmd, 124, '', 'timeout')

def fmt_bytes(b):
    """bytes to human-readable."""
    b = float(b)
    for u in ['B', 'KB', 'MB', 'GB', 'TB']:
        if abs(b) < 1024:
            return f'{b:.1f}{u}' if u != 'B' else f'{int(b)}{u}'
        b /= 1024
    return f'{b:.1f}PB'

def fmt_rate(bps):
    """bytes/sec to human-readable."""
    if bps < 1:
        return '0B/s'
    return fmt_bytes(bps) + '/s'

def fmt_time(secs):
    """seconds to human-readable duration."""
    s = int(secs)
    h, remainder = divmod(s, 3600)
    m, s = divmod(remainder, 60)
    if h:
        return f'{h}h{m:02d}m'
    if m:
        return f'{m}m{s:02d}s'
    return f'{s}s'

def get_country_code():
    """get regulatory domain from iw."""
    r = run(['iw', 'reg', 'get'])
    m = re.search(r'country (\w{2}):', r.stdout)
    if m and m.group(1) not in ('00', '97', '98', '99'):
        return m.group(1)
    return 'PL'

# === adapter detection =========================================

@dataclass
class Adapter:
    iface: str
    phy: str
    driver: str
    chipset: str
    mac: str
    bands: List[str]
    supports_ap: bool
    ap_broken: bool        # iw says AP but driver actually fails
    supports_vif: bool     # can create multiple virtual interfaces (AP + AP, etc.)
    max_vifs: int          # max number of AP VIFs on this phy
    vif_max_channels: int  # max simultaneous channels for VIF combos (usually 1)
    channels: Dict[str, List[int]]

def detect_adapters() -> List[Adapter]:
    """find all wireless adapters and what they can do."""
    adapters = []

    # parse iw dev for iface -> phy mapping
    output = run(['iw', 'dev']).stdout
    current_phy = None
    iface_list = []
    for line in output.splitlines():
        m = re.match(r'phy#(\d+)', line)
        if m:
            current_phy = f'phy{m.group(1)}'
        m = re.match(r'\s+Interface\s+(\S+)', line)
        if m and current_phy:
            iface_list.append((m.group(1), current_phy))

    for iface, phy in iface_list:
        # driver
        driver = ''
        try:
            uevent = Path(f'/sys/class/net/{iface}/device/uevent').read_text()
            for line in uevent.splitlines():
                if line.startswith('DRIVER='):
                    driver = line.split('=', 1)[1]
        except (FileNotFoundError, PermissionError):
            pass

        chipset = DRIVER_NAMES.get(driver, driver or 'unknown')

        # mac
        try:
            mac = Path(f'/sys/class/net/{iface}/address').read_text().strip()
        except (FileNotFoundError, PermissionError):
            mac = '??:??:??:??:??:??'

        # phy capabilities
        phy_info = run(['iw', 'phy', phy, 'info']).stdout
        bands = []
        channels = {}
        supports_ap = False
        supports_vif = False
        max_vifs = 1
        vif_max_channels = 1
        current_band = None
        in_freqs = False
        in_combo = False
        combo_ap_count = 0

        for line in phy_info.splitlines():
            if re.match(r'\s*Band 1:', line):
                current_band = '2.4GHz'
                if current_band not in bands:
                    bands.append(current_band)
                    channels[current_band] = []
                in_freqs = False
                in_combo = False
            elif re.match(r'\s*Band [24]:', line):
                current_band = '5GHz'
                if current_band not in bands:
                    bands.append(current_band)
                    channels[current_band] = []
                in_freqs = False
                in_combo = False
            elif 'Frequencies:' in line:
                in_freqs = True
                in_combo = False
            elif in_freqs and current_band:
                m = re.search(r'\[(\d+)\]', line)
                if m and 'disabled' not in line.lower() and 'no IR' not in line:
                    channels[current_band].append(int(m.group(1)))
                elif not line.strip().startswith('*'):
                    in_freqs = False
            if '* AP' in line:
                supports_ap = True

            # parse valid interface combinations for VIF support
            if 'valid interface combinations' in line.lower():
                in_combo = True
                in_freqs = False
            elif in_combo:
                m = re.search(r'#\{\s*([^}]*AP[^}]*)\s*\}\s*<=\s*(\d+)', line)
                if m:
                    count = int(m.group(2))
                    if count >= 2:
                        supports_vif = True
                        combo_ap_count = max(combo_ap_count, count)
                # how many simultaneous channels
                m_ch = re.search(r'#channels\s*<=\s*(\d+)', line)
                if m_ch:
                    vif_max_channels = max(vif_max_channels, int(m_ch.group(1)))

        if combo_ap_count > 0:
            max_vifs = combo_ap_count

        # flag broken drivers
        ap_broken = driver in AP_BROKEN_DRIVERS
        if ap_broken:
            supports_ap = False

        adapters.append(Adapter(
            iface=iface, phy=phy, driver=driver, chipset=chipset,
            mac=mac, bands=bands, supports_ap=supports_ap,
            ap_broken=ap_broken, supports_vif=supports_vif,
            max_vifs=max_vifs, vif_max_channels=vif_max_channels,
            channels=channels
        ))

    return adapters

# === configuration =============================================

@dataclass
class APConfig:
    iface: str
    ssid: str
    password: str
    channel: int
    band: str       # '2.4GHz' or '5GHz'
    subnet: str     # e.g. '192.168.10'

@dataclass
class Config:
    uplink: str
    aps: List[APConfig]
    vifs: List[Tuple[str, str]] = field(default_factory=list)  # (parent_iface, vif_name)
    monitor: bool = True
    pcap: bool = False
    pcap_dir: str = ''
    dns_log: bool = True
    dns_servers: str = '8.8.8.8,1.1.1.1'
    country: str = 'US'
    web_port: int = 7372

# === interactive wizard ========================================

def _resolve_24g_ap(ap24_iface, ap5_iface, uplink, adapters, ap_capable, args):
    """figure out what to use for the 2.4g ap. handles broken drivers,
    VIF fallback, and role swapping. returns dict with iface, vif_parent,
    new_uplink (all optional)."""
    result = {'iface': None, 'vif_parent': None, 'new_uplink': None}

    # 5g adapter is the VIF candidate
    ap5_adapter = next((a for a in adapters if a.iface == ap5_iface), None) if ap5_iface else None
    vif_possible = (ap5_adapter and ap5_adapter.supports_vif)
    uplink_adapter = next((a for a in adapters if a.iface == uplink), None)

    # single-channel radios can only do two SSIDs on the same band/channel.
    # one radio = one frequency. VIF = dual SSID, not dual band.
    vif_single_channel = (ap5_adapter and ap5_adapter.vif_max_channels <= 1) if ap5_adapter else True

    # check if adapter has broken AP
    def is_broken(iface):
        a = next((a for a in adapters if a.iface == iface), None)
        return a and a.ap_broken

    # --vif flag: force VIF, skip everything else
    if args.vif:
        if not vif_possible:
            if ap5_adapter:
                err(f'--vif requested but {ap5_iface} ({ap5_adapter.chipset}) '
                    f'does not support multiple AP VIFs')
            else:
                err('--vif requested but no 5 GHz AP configured to create VIF on')
            return result
        if vif_single_channel:
            warn(f'{ap5_iface} VIF is single-channel - both APs will run on the '
                 f'{Y}same band and channel{W} as the 5 GHz AP')
            info('This gives two SSIDs on one band, not true dual-band')
        vif_name = f'{ap5_iface}_vif'
        ok(f'VIF mode (--vif): {Cy}{vif_name}{W} on {ap5_iface} ({ap5_adapter.chipset})')
        result['iface'] = vif_name
        result['vif_parent'] = ap5_iface
        return result

    # no --ap-2g specified, auto-select
    if not ap24_iface:
        candidates = [a for a in ap_capable
                      if a.iface != ap5_iface and '2.4GHz' in a.bands]
        if candidates:
            if len(candidates) == 1:
                result['iface'] = candidates[0].iface
                ok(f'Auto-selected {Cy}{candidates[0].iface}{W} for 2.4 GHz AP')
            else:
                info('Multiple 2.4 GHz capable adapters:')
                for i, a in enumerate(candidates, 1):
                    print(f'      {i}) {a.iface} ({a.chipset})')
                idx = ask('Select 2.4 GHz AP interface (or "skip")', '1')
                if idx.lower() != 'skip':
                    try:
                        result['iface'] = candidates[int(idx) - 1].iface
                    except (ValueError, IndexError):
                        warn('Invalid selection, skipping 2.4 GHz AP')
            return result

        # no working adapter available, show options
        return _broken_ap_menu(
            None, ap5_iface, uplink, adapters, ap_capable,
            ap5_adapter, uplink_adapter, vif_possible, vif_single_channel
        )

    # --ap-2g was specified, validate it

    # same iface as 5g -> needs VIF
    if ap24_iface == ap5_iface:
        if not vif_possible:
            err(f'{ap5_iface} does not support multiple AP VIFs')
            return result
        if vif_single_channel:
            warn(f'{ap5_iface} VIF is single-channel - second SSID will share '
                 f'the same band/channel as the 5 GHz AP')
        vif_name = f'{ap5_iface}_vif'
        ok(f'Same adapter: creating VIF {Cy}{vif_name}{W} on {ap5_iface}')
        result['iface'] = vif_name
        result['vif_parent'] = ap5_iface
        return result

    if not is_broken(ap24_iface):
        result['iface'] = ap24_iface
        return result

    # broken adapter specified
    broken_a = next((a for a in adapters if a.iface == ap24_iface), None)
    warn(f'{ap24_iface} ({broken_a.chipset}) does not support AP mode '
         f'({Y}driver {broken_a.driver} broken with nl80211{W})')

    # interactive menu
    return _broken_ap_menu(
        ap24_iface, ap5_iface, uplink, adapters, ap_capable,
        ap5_adapter, uplink_adapter, vif_possible, vif_single_channel
    )


def _broken_ap_menu(broken_iface, ap5_iface, uplink, adapters, ap_capable,
                     ap5_adapter, uplink_adapter, vif_possible, vif_single_channel):
    """menu for when the 2.4g adapter can't do AP mode.
    offers VIF, role swap, pick different, or skip."""
    result = {'iface': None, 'vif_parent': None, 'new_uplink': None}

    if not broken_iface:
        info('No separate 2.4 GHz AP-capable adapter available')
    info('Options:')
    print()
    options = []
    option_num = 1

    # vif option
    if vif_possible and ap5_iface:
        options.append('vif')
        if vif_single_channel:
            print(f'      {Cy}{option_num}{W}) Use VIF on {BOLD}{ap5_iface}{W} '
                  f'({ap5_adapter.chipset}) for a second SSID')
            print(f'         {DIM}Same band & channel as 5 GHz AP (one radio = one channel){W}')
        else:
            print(f'      {Cy}{option_num}{W}) Use VIF on {BOLD}{ap5_iface}{W} '
                  f'({ap5_adapter.chipset}) for both APs')
        option_num += 1

    # swap roles - uplink becomes 2.4g AP, broken one becomes uplink
    # (broken AP != broken client, it works fine for uplink)
    swap_possible = (uplink_adapter and uplink_adapter.supports_ap
                     and '2.4GHz' in uplink_adapter.bands)
    if swap_possible:
        options.append('swap')
        print(f'      {Cy}{option_num}{W}) Swap roles: use {BOLD}{uplink}{W} '
              f'({uplink_adapter.chipset}) as 2.4 GHz AP, '
              f'move uplink to another adapter')
        option_num += 1

    # pick a different adapter
    other_ap = [a for a in ap_capable
                if a.iface != ap5_iface and a.iface != broken_iface
                and '2.4GHz' in a.bands]
    if other_ap:
        options.append('pick')
        iface_list = ', '.join(f'{a.iface} ({a.chipset})' for a in other_ap)
        print(f'      {Cy}{option_num}{W}) Pick a different adapter: {iface_list}')
        option_num += 1

    # skip
    options.append('skip')
    band_label = '5 GHz AP only (single band)' if ap5_iface else 'Skip 2.4 GHz AP'
    print(f'      {Cy}{option_num}{W}) {band_label}')
    print()

    choice = ask('Select option', '1')
    try:
        idx = int(choice) - 1
        action = options[idx]
    except (ValueError, IndexError):
        warn('Invalid selection, skipping 2.4 GHz AP')
        return result

    if action == 'vif':
        vif_name = f'{ap5_iface}_vif'
        ok(f'VIF mode: creating {Cy}{vif_name}{W} on {ap5_iface}')
        if vif_single_channel:
            info('Second AP will share the same band and channel as the primary AP')
        result['iface'] = vif_name
        result['vif_parent'] = ap5_iface

    elif action == 'swap':
        # current uplink becomes the 2.4g AP
        result['iface'] = uplink
        # pick new uplink
        new_uplink_candidates = [a for a in adapters
                                 if a.iface != ap5_iface and a.iface != uplink]
        if len(new_uplink_candidates) == 1:
            result['new_uplink'] = new_uplink_candidates[0].iface
            ok(f'Swapped: {Cy}{uplink}{W} -> 2.4 GHz AP, '
               f'{Cy}{result["new_uplink"]}{W} -> uplink')
        else:
            info('Select new uplink interface:')
            for i, a in enumerate(new_uplink_candidates, 1):
                note = f' {Y}(broken AP, works as client){W}' if a.ap_broken else ''
                print(f'      {i}) {a.iface} ({a.chipset}){note}')
            idx_str = ask('New uplink', '1')
            try:
                result['new_uplink'] = new_uplink_candidates[int(idx_str) - 1].iface
                ok(f'Swapped: {Cy}{uplink}{W} -> 2.4 GHz AP, '
                   f'{Cy}{result["new_uplink"]}{W} -> uplink')
            except (ValueError, IndexError):
                warn('Invalid selection, skipping 2.4 GHz AP')
                result['iface'] = None

    elif action == 'pick':
        if len(other_ap) == 1:
            result['iface'] = other_ap[0].iface
            ok(f'Selected {Cy}{other_ap[0].iface}{W} for 2.4 GHz AP')
        else:
            for i, a in enumerate(other_ap, 1):
                print(f'      {i}) {a.iface} ({a.chipset})')
            idx_str = ask('Select adapter', '1')
            try:
                result['iface'] = other_ap[int(idx_str) - 1].iface
            except (ValueError, IndexError):
                warn('Invalid selection, skipping 2.4 GHz AP')

    # skip: iface stays None

    return result


def wizard(adapters: List[Adapter], args) -> Config:
    """build config from CLI args + interactive prompts."""

    if not adapters:
        err('No wireless adapters detected')
        sys.exit(1)

    # show detected adapters
    info('Detected wireless adapters:\n')
    print(f'    {BOLD}{"#":<4} {"Interface":<12} {"Chipset":<16} {"Bands":<14} {"AP":<10} {"VIF"}{W}')
    print(f'    {"-"*4} {"-"*12} {"-"*16} {"-"*14} {"-"*10} {"-"*5}')
    for i, a in enumerate(adapters, 1):
        if a.ap_broken:
            ap_str = f'{R}broken{W}'
        elif a.supports_ap:
            ap_str = f'{G}yes{W}'
        else:
            ap_str = f'{R}no{W}'
        band_str = ', '.join(a.bands) if a.bands else f'{DIM}none{W}'
        vif_str = f'{G}{a.max_vifs}x{W}' if a.supports_vif else f'{DIM}-{W}'
        print(f'    {Cy}{i:<4}{W} {a.iface:<12} {a.chipset:<16} {band_str:<14} {ap_str:<10} {vif_str}')
    # warn about broken drivers
    broken = [a for a in adapters if a.ap_broken]
    if broken:
        print()
        for a in broken:
            warn(f'{a.iface} ({a.chipset}): {Y}driver {a.driver} has broken AP mode with nl80211{W}')
    print()

    if len(adapters) < 2:
        err('Need at least 2 wireless interfaces (1 uplink + 1 AP)')
        sys.exit(1)

    # uplink interface
    if args.uplink:
        uplink = args.uplink
    else:
        idx = ask('Select uplink interface (connects to hotspot)', '1')
        try:
            uplink = adapters[int(idx) - 1].iface
        except (ValueError, IndexError):
            err(f'Invalid selection: {idx}')
            sys.exit(1)
    ok(f'Uplink: {Cy}{uplink}{W}')

    # AP interfaces
    ap_capable = [a for a in adapters if a.iface != uplink and a.supports_ap]
    all_non_uplink = [a for a in adapters if a.iface != uplink]

    if not ap_capable:
        # maybe swapping uplink could help
        uplink_adapter = next((a for a in adapters if a.iface == uplink), None)
        if uplink_adapter and uplink_adapter.supports_ap:
            warn('No AP-capable adapters available with current uplink assignment')
            info(f'However, {Cy}{uplink}{W} ({uplink_adapter.chipset}) supports AP mode')
            info('Consider swapping: use a different adapter as uplink')
        err('No AP-capable adapters available after selecting uplink')
        sys.exit(1)

    aps = []
    vifs_to_create = []  # list of (parent_iface, vif_name) to create
    subnet_idx = 10      # 192.168.10.x, 192.168.11.x, ...
    ap5_iface = args.ap_5g
    ap24_iface = args.ap_2g
    vif_parent = None

    # 5g AP
    if not ap5_iface:
        candidates = [a for a in ap_capable if '5GHz' in a.bands]
        if candidates:
            if len(candidates) == 1:
                ap5_iface = candidates[0].iface
                ok(f'Auto-selected {Cy}{ap5_iface}{W} for 5 GHz AP')
            else:
                info('Multiple 5 GHz capable adapters:')
                for i, a in enumerate(candidates, 1):
                    vif_tag = f' {G}(VIF capable){W}' if a.supports_vif else ''
                    print(f'      {i}) {a.iface} ({a.chipset}){vif_tag}')
                idx = ask('Select 5 GHz AP interface (or "skip")', '1')
                if idx.lower() != 'skip':
                    try:
                        ap5_iface = candidates[int(idx) - 1].iface
                    except (ValueError, IndexError):
                        warn('Invalid selection, skipping 5 GHz AP')
        else:
            info('No 5 GHz capable adapters found, skipping 5 GHz AP')
    else:
        # validate user-specified interface
        a = next((a for a in adapters if a.iface == ap5_iface), None)
        if a and a.ap_broken:
            warn(f'{ap5_iface} has broken AP mode (driver: {a.driver})')
            ap5_iface = None

    if ap5_iface:
        ssid = args.ssid_5g or ask('5 GHz SSID', 'MyNetwork_5G')
        adapter = next((a for a in adapters if a.iface == ap5_iface), None)
        avail_ch = adapter.channels.get('5GHz', [36]) if adapter else [36]
        default_ch = args.channel_5g or (44 if 44 in avail_ch else (avail_ch[0] if avail_ch else 36))
        if not args.channel_5g and avail_ch:
            info(f'Available 5 GHz channels: {DIM}{", ".join(str(c) for c in avail_ch)}{W}')
        ch = int(args.channel_5g or ask('5 GHz channel', str(default_ch)))
        aps.append(APConfig(
            iface=ap5_iface, ssid=ssid, password='',  # set below
            channel=ch, band='5GHz', subnet=f'192.168.{subnet_idx}'
        ))
        subnet_idx += 1

    # 2.4g AP
    ap24_resolved = _resolve_24g_ap(
        ap24_iface, ap5_iface, uplink, adapters, ap_capable, args
    )
    ap24_iface = ap24_resolved['iface']
    vif_parent = ap24_resolved.get('vif_parent')
    new_uplink = ap24_resolved.get('new_uplink')
    if vif_parent:
        vifs_to_create.append((vif_parent, ap24_iface))
    if new_uplink:
        uplink = new_uplink
        ok(f'Uplink changed to: {Cy}{uplink}{W}')

    if ap24_iface:
        ssid = args.ssid_2g or ask('2nd AP SSID', 'MyNetwork_2G')

        if vif_parent:
            # VIF on single-channel radio: same band/channel as parent
            parent_ap = next((a for a in aps if a.iface == vif_parent), None)
            parent_adapter = next((a for a in adapters if a.iface == vif_parent), None)
            if parent_ap and parent_adapter and parent_adapter.vif_max_channels <= 1:
                ch = parent_ap.channel
                band = parent_ap.band
                info(f'VIF shares radio with {parent_ap.ssid} -> '
                     f'{band} ch{ch} (single-channel constraint)')
            else:
                # multi-channel VIF (rare) - user picks freely
                ch_adapter = next((a for a in adapters if a.iface == vif_parent), None)
                avail_ch = ch_adapter.channels.get('2.4GHz', [1, 6, 11]) if ch_adapter else [1, 6, 11]
                default_ch = args.channel_2g or (1 if 1 in avail_ch else (avail_ch[0] if avail_ch else 1))
                if not args.channel_2g and avail_ch:
                    info(f'Available 2.4 GHz channels: {DIM}{", ".join(str(c) for c in avail_ch)}{W}')
                ch = int(args.channel_2g or ask('2.4 GHz channel', str(default_ch)))
                band = '2.4GHz'
        else:
            ch_adapter = next((a for a in adapters if a.iface == ap24_iface), None)
            avail_ch = ch_adapter.channels.get('2.4GHz', [1, 6, 11]) if ch_adapter else [1, 6, 11]
            default_ch = args.channel_2g or (1 if 1 in avail_ch else (avail_ch[0] if avail_ch else 1))
            if not args.channel_2g and avail_ch:
                info(f'Available 2.4 GHz channels: {DIM}{", ".join(str(c) for c in avail_ch)}{W}')
            ch = int(args.channel_2g or ask('2.4 GHz channel', str(default_ch)))
            band = '2.4GHz'

        aps.append(APConfig(
            iface=ap24_iface, ssid=ssid, password='',
            channel=ch, band=band, subnet=f'192.168.{subnet_idx}'
        ))
        subnet_idx += 1

    if not aps:
        err('No access points configured')
        sys.exit(1)

    # password
    password = args.password
    if not password:
        password = ask_pass('WPA2 password for all APs')
        while not password or len(password) < 8 or len(password) > 63:
            err('WPA2 password must be 8-63 characters')
            password = ask_pass('WPA2 password')
    for ap in aps:
        ap.password = password

    # options
    monitor = not args.no_monitor
    pcap = args.pcap is not None
    pcap_dir = args.pcap if (args.pcap and args.pcap != '_FLAG_') else str(WORK_DIR / 'pcap')
    dns_log = not args.no_dns_log
    country = args.country or get_country_code()

    print()
    ok('Configuration:')
    print(f'    Uplink:  {Cy}{uplink}{W}')
    for ap in aps:
        vif_tag = ''
        for parent, vname in vifs_to_create:
            if ap.iface == vname:
                vif_tag = f' {M}(VIF on {parent}){W}'
        print(f'    AP:      {Cy}{ap.iface}{W} -> {BOLD}{ap.ssid}{W} ({ap.band} ch{ap.channel}){vif_tag}')
    print(f'    Country: {country}  Monitor: {"yes" if monitor else "no"}  '
          f'PCAP: {"yes" if pcap else "no"}  DNS log: {"yes" if dns_log else "no"}')
    print()

    confirm = ask('Start GoodTwin?', 'Y')
    if confirm.lower() not in ('y', 'yes', ''):
        info('Cancelled.')
        sys.exit(0)

    return Config(
        uplink=uplink, aps=aps, vifs=vifs_to_create, monitor=monitor,
        pcap=pcap, pcap_dir=pcap_dir, dns_log=dns_log, country=country,
        web_port=args.web_port
    )

# === service manager ===========================================

class ServiceManager:
    """manages hostapd, dnsmasq, iptables, and interface lifecycle."""

    def __init__(self, config: Config):
        self.config = config
        self.procs: OrderedDict[str, subprocess.Popen] = OrderedDict()
        self._managed_ifaces: List[str] = []
        self._created_vifs: List[str] = []
        self._orig_ip_forward = '0'
        self._nm_running = False
        self._cleaned = False

    def setup(self):
        """bring everything up."""
        WORK_DIR.mkdir(parents=True, exist_ok=True)
        if self.config.pcap:
            Path(self.config.pcap_dir).mkdir(parents=True, exist_ok=True)

        self._save_state()
        self._setup_interfaces()
        self._start_hostapd()
        self._assign_ips()
        self._start_dnsmasq()
        self._setup_nat()
        if self.config.pcap:
            self._start_pcap()

    def cleanup(self):
        """tear it all down and restore original state."""
        if self._cleaned:
            return
        self._cleaned = True
        print()
        info('Shutting down GoodTwin...')

        # stop processes in reverse order
        for name in reversed(list(self.procs)):
            proc = self.procs[name]
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
            ok(f'Stopped {name}')

        # iptables cleanup
        self._teardown_nat()

        # restore ip forwarding
        try:
            Path('/proc/sys/net/ipv4/ip_forward').write_text(self._orig_ip_forward)
        except PermissionError:
            pass
        ok('Restored IP forwarding')

        # delete VIF interfaces we created
        for vif_name in self._created_vifs:
            run(['iw', 'dev', vif_name, 'del'])
            ok(f'Removed VIF {vif_name}')

        # restore physical interfaces (VIFs already gone)
        for iface in self._managed_ifaces:
            if iface in self._created_vifs:
                continue
            run(['ip', 'addr', 'flush', 'dev', iface])
            run(['ip', 'link', 'set', iface, 'down'])
            if self._nm_running:
                run(['nmcli', 'device', 'set', iface, 'managed', 'yes'])
        ok('Restored interfaces')

        # clean work dir (keep pcap)
        for f in WORK_DIR.glob('*'):
            if f.is_file():
                f.unlink()
            elif f.is_dir() and f.name != 'pcap':
                for sub in f.iterdir():
                    sub.unlink()
                f.rmdir()

        ok(f'Cleanup complete{W}')
        if self.config.pcap:
            info(f'PCAP files saved in: {Cy}{self.config.pcap_dir}{W}')

    def _save_state(self):
        """snapshot current state so we can restore it later."""
        try:
            self._orig_ip_forward = Path('/proc/sys/net/ipv4/ip_forward').read_text().strip()
        except (FileNotFoundError, PermissionError):
            self._orig_ip_forward = '0'

        r = run(['systemctl', 'is-active', 'NetworkManager'])
        self._nm_running = r.stdout.strip() == 'active'

    def _setup_interfaces(self):
        """release AP interfaces from networkmanager and bring up.
        VIF interfaces get created later in _start_hostapd."""
        run(['rfkill', 'unblock', 'wifi'])

        vif_ifaces = {vname for _, vname in self.config.vifs}
        for ap in self.config.aps:
            iface = ap.iface

            # VIF interfaces don't exist yet, created in _start_hostapd
            if iface in vif_ifaces:
                continue

            # release from NM
            if self._nm_running:
                run(['nmcli', 'device', 'set', iface, 'managed', 'no'])
                info(f'Released {Cy}{iface}{W} from NetworkManager')
            time.sleep(0.3)

            # clean slate
            run(['ip', 'addr', 'flush', 'dev', iface])
            run(['ip', 'link', 'set', iface, 'up'])
            self._managed_ifaces.append(iface)

    def _start_hostapd(self):
        """write hostapd configs and start one instance per AP.
        VIF interfaces get created manually with iw first - hostapd's bss=
        doesn't work on mt76 and most USB drivers so we do it ourselves."""
        vif_ifaces = {vname: parent for parent, vname in self.config.vifs}

        for ap in self.config.aps:
            is_vif = ap.iface in vif_ifaces

            # create VIF interface if needed
            if is_vif:
                parent = vif_ifaces[ap.iface]
                # clean up leftover from previous run
                run(['iw', 'dev', ap.iface, 'del'])

                r = run(['iw', 'dev', parent, 'interface', 'add',
                          ap.iface, 'type', '__ap'])
                if r.returncode != 0:
                    err(f'Failed to create VIF {ap.iface} on {parent}:')
                    print(f'    {DIM}{r.stderr.strip()}{W}')
                    self.cleanup()
                    sys.exit(1)

                # set a distinct MAC so the two APs don't collide
                parent_mac = run(['cat', f'/sys/class/net/{parent}/address']).stdout.strip()
                if parent_mac and parent_mac != '??:??:??:??:??:??':
                    octets = parent_mac.split(':')
                    # flip locally-administered bit
                    octets[0] = f'{int(octets[0], 16) | 0x02:02x}'
                    vif_mac = ':'.join(octets)
                    run(['ip', 'link', 'set', ap.iface, 'down'])
                    run(['ip', 'link', 'set', ap.iface, 'address', vif_mac])

                self._created_vifs.append(ap.iface)
                ok(f'Created VIF: {Cy}{ap.iface}{W} on {parent}')

                # release from NM if needed
                if self._nm_running:
                    run(['nmcli', 'device', 'set', ap.iface, 'managed', 'no'])
                run(['ip', 'link', 'set', ap.iface, 'down'])
                self._managed_ifaces.append(ap.iface)

            # write hostapd config
            conf_path = WORK_DIR / f'hostapd_{ap.iface}.conf'
            log_path = WORK_DIR / f'hostapd_{ap.iface}.log'

            hw_mode = 'a' if ap.band == '5GHz' else 'g'
            conf = (
                f'interface={ap.iface}\n'
                f'driver=nl80211\n'
                f'ssid={ap.ssid}\n'
                f'hw_mode={hw_mode}\n'
                f'channel={ap.channel}\n'
                f'country_code={self.config.country}\n'
                f'ieee80211d=1\n'
                f'ieee80211n=1\n'
                f'wmm_enabled=1\n'
            )
            if ap.band == '5GHz':
                conf += 'ieee80211ac=1\n'

            conf += (
                f'wpa=2\n'
                f'wpa_passphrase={ap.password}\n'
                f'wpa_key_mgmt=WPA-PSK\n'
                f'rsn_pairwise=CCMP\n'
                f'ctrl_interface={WORK_DIR}/hostapd_ctrl_{ap.iface}\n'
                f'ctrl_interface_group=0\n'
            )

            conf_path.write_text(conf)

            # start hostapd
            log_fh = open(log_path, 'w')
            proc = subprocess.Popen(
                ['hostapd', str(conf_path)],
                stdout=log_fh, stderr=subprocess.STDOUT
            )
            time.sleep(2)

            if proc.poll() is not None:
                log_fh.close()
                err(f'hostapd failed for {ap.iface} ({ap.ssid}):')
                try:
                    for line in log_path.read_text().splitlines()[-8:]:
                        print(f'    {DIM}{line}{W}')
                except Exception:
                    pass
                self.cleanup()
                sys.exit(1)

            self.procs[f'hostapd_{ap.iface}'] = proc
            vif_tag = f' {M}(VIF on {vif_ifaces[ap.iface]}){W}' if is_vif else ''
            ok(f'hostapd started: {Cy}{ap.ssid}{W} on {ap.iface} '
               f'({ap.band} ch{ap.channel}){vif_tag}')

    def _assign_ips(self):
        """assign gateway IPs after hostapd is up."""
        for ap in self.config.aps:
            gateway = f'{ap.subnet}.1'
            # wait for interface to exist and come up
            for attempt in range(20):
                r = run(['ip', 'link', 'show', ap.iface])
                if r.returncode == 0 and 'state UP' in r.stdout:
                    break
                time.sleep(0.3)
            run(['ip', 'addr', 'add', f'{gateway}/24', 'dev', ap.iface])
            run(['ip', 'link', 'set', ap.iface, 'up'])

    def _start_dnsmasq(self):
        """write dnsmasq configs and start one per AP."""
        for ap in self.config.aps:
            conf_path = WORK_DIR / f'dnsmasq_{ap.iface}.conf'
            lease_path = WORK_DIR / f'leases_{ap.iface}'
            dns_log_path = WORK_DIR / f'dns_{ap.iface}.log'

            gateway = f'{ap.subnet}.1'
            servers = '\n'.join(f'server={s}' for s in self.config.dns_servers.split(','))

            conf = (
                f'interface={ap.iface}\n'
                f'listen-address={gateway}\n'
                f'bind-dynamic\n'
                f'except-interface=lo\n'
                f'dhcp-range={ap.subnet}.10,{ap.subnet}.250,255.255.255.0,24h\n'
                f'dhcp-option=option:router,{gateway}\n'
                f'dhcp-option=option:dns-server,{gateway}\n'
                f'{servers}\n'
                f'no-resolv\n'
                f'no-hosts\n'
                f'dhcp-leasefile={lease_path}\n'
                f'pid-file={WORK_DIR}/dnsmasq_{ap.iface}.pid\n'
            )

            if self.config.dns_log:
                conf += (
                    f'log-queries\n'
                    f'log-facility={dns_log_path}\n'
                )

            conf_path.write_text(conf)

            proc = subprocess.Popen(
                ['dnsmasq', '-C', str(conf_path), '-k'],
                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE
            )
            time.sleep(1)

            if proc.poll() is not None:
                _, stderr = proc.communicate()
                err(f'dnsmasq failed for {ap.iface}:')
                for line in stderr.splitlines()[-5:]:
                    print(f'    {DIM}{line}{W}')
                self.cleanup()
                sys.exit(1)

            self.procs[f'dnsmasq_{ap.iface}'] = proc
            ok(f'dnsmasq started: {Cy}{gateway}{W} DHCP on {ap.iface}')

    def _setup_nat(self):
        """enable ip forwarding and set up iptables NAT."""
        # forwarding
        Path('/proc/sys/net/ipv4/ip_forward').write_text('1')

        uplink = self.config.uplink

        # custom chains for easy cleanup
        run(['iptables', '-N', 'GOODTWIN'])
        run(['iptables', '-I', 'FORWARD', '1', '-j', 'GOODTWIN'])
        run(['iptables', '-N', 'GOODTWIN_IN'])
        run(['iptables', '-I', 'INPUT', '1', '-j', 'GOODTWIN_IN'])

        for ap in self.config.aps:
            # AP -> uplink
            run(['iptables', '-A', 'GOODTWIN',
                 '-i', ap.iface, '-o', uplink, '-j', 'ACCEPT'])
            # return traffic
            run(['iptables', '-A', 'GOODTWIN',
                 '-i', uplink, '-o', ap.iface,
                 '-m', 'state', '--state', 'RELATED,ESTABLISHED', '-j', 'ACCEPT'])
            # masquerade
            run(['iptables', '-t', 'nat', '-A', 'POSTROUTING',
                 '-o', uplink, '-s', f'{ap.subnet}.0/24',
                 '-j', 'MASQUERADE', '-m', 'comment', '--comment', 'goodtwin'])
            # allow clients to reach web dashboard
            run(['iptables', '-A', 'GOODTWIN_IN',
                 '-i', ap.iface, '-p', 'tcp', '--dport', str(self.config.web_port),
                 '-j', 'ACCEPT'])

        ok(f'NAT configured: routing through {Cy}{uplink}{W}')

    def _teardown_nat(self):
        """remove iptables rules."""
        # forward chain
        run(['iptables', '-D', 'FORWARD', '-j', 'GOODTWIN'])
        run(['iptables', '-F', 'GOODTWIN'])
        run(['iptables', '-X', 'GOODTWIN'])
        # input chain
        run(['iptables', '-D', 'INPUT', '-j', 'GOODTWIN_IN'])
        run(['iptables', '-F', 'GOODTWIN_IN'])
        run(['iptables', '-X', 'GOODTWIN_IN'])

        # nat rules
        uplink = self.config.uplink
        for ap in self.config.aps:
            run(['iptables', '-t', 'nat', '-D', 'POSTROUTING',
                 '-o', uplink, '-s', f'{ap.subnet}.0/24',
                 '-j', 'MASQUERADE', '-m', 'comment', '--comment', 'goodtwin'])
        ok('NAT rules removed')

    def _start_pcap(self):
        """start tcpdump on each AP interface."""
        ts = time.strftime('%Y%m%d_%H%M%S')
        for ap in self.config.aps:
            pcap_file = f'{self.config.pcap_dir}/{ap.iface}_{ts}.pcap'
            proc = subprocess.Popen(
                ['tcpdump', '-i', ap.iface, '-w', pcap_file, '-U'],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
            )
            self.procs[f'tcpdump_{ap.iface}'] = proc
            ok(f'PCAP capture: {Cy}{pcap_file}{W}')

# === monitor ===================================================

@dataclass
class ClientInfo:
    mac: str
    ip: str = ''
    hostname: str = ''
    ap_iface: str = ''
    ap_ssid: str = ''
    rx_bytes: int = 0
    tx_bytes: int = 0
    rx_rate: float = 0.0
    tx_rate: float = 0.0
    signal: int = 0
    connected_time: int = 0
    _prev_rx: int = 0
    _prev_tx: int = 0
    _prev_time: float = 0.0


class Monitor:
    """collects client info, bandwidth stats, and DNS queries."""

    DNS_RE = re.compile(r'query\[(\w+)\]\s+(\S+)\s+from\s+(\S+)')
    STATION_RE = re.compile(r'^Station\s+(\S+)')

    def __init__(self, config: Config):
        self.config = config
        self.clients: Dict[str, ClientInfo] = {}
        self.dns_queries: List[Tuple[str, str, str]] = []  # (time, ip, domain)
        self.total_rx: int = 0
        self.total_tx: int = 0
        self.total_pkts: int = 0
        self.uplink_ok: bool = False
        self.uplink_ssid: str = ''
        self.uplink_signal: int = 0
        self.uplink_ip: str = ''
        self._dns_pos: Dict[str, int] = {}  # file path -> read offset
        self._baseline = self._snapshot_counters()  # subtract from all reads

    def update(self):
        """refresh everything."""
        self._scan_clients()
        self._update_stats()
        self._update_uplink()
        if self.config.dns_log:
            self._read_dns()

    def _scan_clients(self):
        """scan connected stations and match with DHCP leases."""
        seen_macs = set()

        for ap in self.config.aps:
            # station info from iw
            r = run(['iw', 'dev', ap.iface, 'station', 'dump'])
            stations = self._parse_stations(r.stdout)

            # lease info
            leases = self._parse_leases(ap.iface)

            for st in stations:
                mac = st['mac'].lower()
                seen_macs.add(mac)
                lease = leases.get(mac, {})

                now = time.time()
                if mac in self.clients:
                    c = self.clients[mac]
                    # calculate rates
                    dt = now - c._prev_time if c._prev_time > 0 else 1.0
                    if dt > 0 and c._prev_time > 0:
                        c.rx_rate = max(0, (st.get('rx_bytes', 0) - c._prev_rx)) / dt
                        c.tx_rate = max(0, (st.get('tx_bytes', 0) - c._prev_tx)) / dt
                else:
                    c = ClientInfo(mac=mac)
                    self.clients[mac] = c

                c.ip = lease.get('ip', c.ip)
                c.hostname = lease.get('hostname', c.hostname)
                c.ap_iface = ap.iface
                c.ap_ssid = ap.ssid
                c.rx_bytes = st.get('rx_bytes', 0)
                c.tx_bytes = st.get('tx_bytes', 0)
                c.signal = st.get('signal', 0)
                c.connected_time = st.get('connected_time', 0)
                c._prev_rx = c.rx_bytes
                c._prev_tx = c.tx_bytes
                c._prev_time = now

        # remove disconnected clients
        for mac in list(self.clients):
            if mac not in seen_macs:
                del self.clients[mac]

    def _parse_stations(self, output: str) -> List[dict]:
        """parse iw station dump output."""
        stations = []
        current = None
        for line in output.splitlines():
            m = self.STATION_RE.match(line)
            if m:
                if current:
                    stations.append(current)
                current = {'mac': m.group(1)}
            elif current and '\t' in line:
                parts = line.strip().split(':', 1)
                if len(parts) == 2:
                    key = parts[0].strip()
                    val = parts[1].strip()
                    if key == 'rx bytes':
                        current['rx_bytes'] = int(val)
                    elif key == 'tx bytes':
                        current['tx_bytes'] = int(val)
                    elif key == 'signal':
                        m2 = re.match(r'(-?\d+)', val)
                        if m2:
                            current['signal'] = int(m2.group(1))
                    elif key == 'connected time':
                        m2 = re.match(r'(\d+)', val)
                        if m2:
                            current['connected_time'] = int(m2.group(1))
        if current:
            stations.append(current)
        return stations

    def _parse_leases(self, iface: str) -> Dict[str, dict]:
        """parse dnsmasq lease file."""
        leases = {}
        lease_path = WORK_DIR / f'leases_{iface}'
        try:
            for line in lease_path.read_text().splitlines():
                parts = line.split()
                if len(parts) >= 4:
                    mac = parts[1].lower()
                    leases[mac] = {
                        'ip': parts[2],
                        'hostname': parts[3] if parts[3] != '*' else ''
                    }
        except FileNotFoundError:
            pass
        return leases

    @staticmethod
    def _read_counter(path):
        try:
            return int(Path(path).read_text().strip())
        except (FileNotFoundError, ValueError):
            return 0

    def _snapshot_counters(self):
        """snapshot interface counters."""
        snap = {}
        for ap in self.config.aps:
            b = f'/sys/class/net/{ap.iface}/statistics'
            snap[ap.iface] = (
                self._read_counter(f'{b}/rx_bytes'),
                self._read_counter(f'{b}/tx_bytes'),
                self._read_counter(f'{b}/rx_packets'),
                self._read_counter(f'{b}/tx_packets'),
            )
        return snap

    def _update_stats(self):
        """update traffic stats relative to startup baseline."""
        self.total_rx = 0
        self.total_tx = 0
        self.total_pkts = 0
        for ap in self.config.aps:
            b = f'/sys/class/net/{ap.iface}/statistics'
            base = self._baseline.get(ap.iface, (0, 0, 0, 0))
            self.total_rx += self._read_counter(f'{b}/rx_bytes') - base[0]
            self.total_tx += self._read_counter(f'{b}/tx_bytes') - base[1]
            self.total_pkts += self._read_counter(f'{b}/rx_packets') - base[2]
            self.total_pkts += self._read_counter(f'{b}/tx_packets') - base[3]

    def _update_uplink(self):
        """check uplink status."""
        iface = self.config.uplink

        # has an IP?
        r = run(['ip', '-4', 'addr', 'show', iface])
        ip_match = re.search(r'inet\s+([\d.]+)/', r.stdout)
        self.uplink_ip = ip_match.group(1) if ip_match else ''
        self.uplink_ok = bool(self.uplink_ip)

        # connected SSID and signal
        r = run(['iw', 'dev', iface, 'link'])
        ssid_match = re.search(r'SSID:\s+(.+)', r.stdout)
        self.uplink_ssid = ssid_match.group(1).strip() if ssid_match else ''
        sig_match = re.search(r'signal:\s+(-?\d+)', r.stdout)
        self.uplink_signal = int(sig_match.group(1)) if sig_match else 0

    def _read_dns(self):
        """read new DNS queries from dnsmasq logs."""
        for ap in self.config.aps:
            log_path = str(WORK_DIR / f'dns_{ap.iface}.log')
            try:
                with open(log_path, 'r') as f:
                    pos = self._dns_pos.get(log_path, 0)
                    f.seek(pos)
                    new_lines = f.readlines()
                    self._dns_pos[log_path] = f.tell()
            except FileNotFoundError:
                continue

            for line in new_lines:
                m = self.DNS_RE.search(line)
                if m:
                    qtype, domain, from_ip = m.groups()
                    # extract time
                    tm = re.search(r'(\d{2}:\d{2}:\d{2})', line)
                    ts = tm.group(1) if tm else time.strftime('%H:%M:%S')
                    self.dns_queries.append((ts, from_ip, domain))

        # cap at 200
        if len(self.dns_queries) > 200:
            self.dns_queries = self.dns_queries[-200:]

# === dashboard =================================================

class Dashboard:
    """live terminal dashboard."""

    def __init__(self, config: Config, monitor: Monitor):
        self.config = config
        self.monitor = monitor
        self.start_time = time.time()

    def run(self):
        """main loop, blocks until ctrl+c."""
        print('\033[?25l', end='', flush=True)  # hide cursor
        try:
            while True:
                self.monitor.update()
                self._draw()
                time.sleep(2)
        except KeyboardInterrupt:
            raise
        finally:
            print('\033[?25h', end='', flush=True)  # show cursor

    def _draw(self):
        """redraw everything."""
        # clear and move to top
        print('\033[2J\033[H', end='')

        runtime = fmt_time(time.time() - self.start_time)
        total_traffic = fmt_bytes(self.monitor.total_rx + self.monitor.total_tx)

        # header
        print(f'  {G}{BOLD}GoodTwin{W}  |  '
              f'{DIM}Runtime:{W} {runtime}  |  '
              f'{DIM}Traffic:{W} {total_traffic}  |  '
              f'{DIM}Packets:{W} {self.monitor.total_pkts:,}')
        print(f'  {"-" * 68}')

        # uplink
        if self.monitor.uplink_ok:
            status = f'{G}* UP{W}'
            sig = f'{self.monitor.uplink_signal} dBm' if self.monitor.uplink_signal else ''
            print(f'  {B}Uplink:{W}  {self.config.uplink} -> '
                  f'{BOLD}{self.monitor.uplink_ssid}{W}  {sig}  '
                  f'{self.monitor.uplink_ip}  {status}')
        else:
            print(f'  {B}Uplink:{W}  {self.config.uplink}  {R}* DOWN{W}')
        print()

        # access points
        print(f'  {B}Access Points:{W}')
        print(f'    {"SSID":<24} {"Band":<7} {"Ch":<5} {"Iface":<8} {"Clients"}')
        print(f'    {"-"*24} {"-"*7} {"-"*5} {"-"*8} {"-"*7}')
        for ap in self.config.aps:
            n = sum(1 for c in self.monitor.clients.values() if c.ap_iface == ap.iface)
            client_color = G if n > 0 else DIM
            print(f'    {Cy}{ap.ssid:<24}{W} {ap.band:<7} {ap.channel:<5} '
                  f'{ap.iface:<8} {client_color}{n}{W}')
        print()

        # clients
        clients = sorted(self.monitor.clients.values(),
                         key=lambda c: (c.ap_iface, c.ip))
        print(f'  {B}Connected Clients ({len(clients)}):{W}')
        if clients:
            print(f'    {"MAC":<20} {"IP":<16} {"Host":<14} {"AP":<6} '
                  f'{"Sig":<7} {"↓ Rate":<10} {"↑ Rate":<10} {"Time"}')
            print(f'    {"-"*20} {"-"*16} {"-"*14} {"-"*6} '
                  f'{"-"*7} {"-"*10} {"-"*10} {"-"*6}')
            for c in clients:
                sig = f'{c.signal}' if c.signal else ''
                host = (c.hostname[:13] if c.hostname else '')
                band = ''
                for ap in self.config.aps:
                    if ap.iface == c.ap_iface:
                        band = '5G' if ap.band == '5GHz' else '2.4G'
                conn_time = fmt_time(c.connected_time) if c.connected_time else ''
                print(f'    {DIM}{c.mac}{W} {c.ip:<16} {host:<14} '
                      f'{Y}{band:<6}{W} {sig:<7} '
                      f'{G}{fmt_rate(c.rx_rate):<10}{W} '
                      f'{Cy}{fmt_rate(c.tx_rate):<10}{W} '
                      f'{DIM}{conn_time}{W}')
        else:
            print(f'    {DIM}Waiting for clients...{W}')
        print()

        # dns queries
        if self.config.dns_log and self.monitor.dns_queries:
            recent = self.monitor.dns_queries[-12:]
            print(f'  {B}Recent DNS Queries:{W}')
            for ts, ip, domain in recent:
                # last octet only
                octets = ip.split('.')
                short_ip = f'.{octets[-1]}' if len(octets) == 4 else ip
                print(f'    {DIM}{ts}{W}  {short_ip:>5}  {domain}')
            print()

        # footer
        pcap_indicator = f'  |  {G}* PCAP{W}' if self.config.pcap else ''
        print(f'  {DIM}Ctrl+C to shutdown  |  Refresh: 2s{pcap_indicator}{W}')

        sys.stdout.flush()

# === web dashboard =============================================

WEB_HTML = '''<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>GoodTwin Dashboard</title>
<style>
*{box-sizing:border-box;margin:0;padding:0}
:root{--bg:#0f0f1a;--card:#1a1a2e;--border:#2a2a4a;--text:#d0d0d0;
--dim:#707090;--green:#4ecca3;--red:#e84545;--yellow:#f0c040;
--cyan:#45b5e8;--accent:#0f3460;--mono:'Consolas','Monaco','Courier New',monospace}
body{background:var(--bg);color:var(--text);font-family:var(--mono);
font-size:14px;padding:12px;max-width:1200px;margin:0 auto}
.hdr{display:flex;flex-wrap:wrap;align-items:center;gap:8px 24px;
padding:12px 16px;background:var(--card);border:1px solid var(--border);
border-radius:8px;margin-bottom:12px}
.hdr h1{color:var(--green);font-size:18px;margin-right:auto}
.hdr .stat{color:var(--dim);font-size:13px}
.hdr .stat b{color:var(--text);font-weight:normal}
.dot{display:inline-block;width:8px;height:8px;border-radius:50%;margin-right:4px}
.dot.up{background:var(--green)}.dot.down{background:var(--red)}
.dot.sse{background:var(--green);animation:pulse 2s infinite}
@keyframes pulse{0%,100%{opacity:1}50%{opacity:.3}}
.card{background:var(--card);border:1px solid var(--border);border-radius:8px;
padding:12px 16px;margin-bottom:12px}
.card h2{font-size:14px;color:var(--cyan);margin-bottom:8px;font-weight:normal}
table{width:100%;border-collapse:collapse;font-size:13px}
th{text-align:left;color:var(--dim);font-weight:normal;padding:4px 8px;
border-bottom:1px solid var(--border);white-space:nowrap}
td{padding:4px 8px;border-bottom:1px solid #1f1f35;white-space:nowrap}
tr:hover td{background:#1f1f35}
.green{color:var(--green)}.red{color:var(--red)}.yellow{color:var(--yellow)}
.cyan{color:var(--cyan)}.dim{color:var(--dim)}
.dns-log{max-height:220px;overflow-y:auto;font-size:12px}
.dns-row{padding:2px 0;border-bottom:1px solid #1a1a2a}
.uplink-row{display:flex;flex-wrap:wrap;gap:6px 20px;align-items:center}
.badge{display:inline-block;padding:1px 8px;border-radius:4px;font-size:12px}
.badge.up{background:#1a3a2a;color:var(--green)}
.badge.down{background:#3a1a1a;color:var(--red)}
.status-bar{display:flex;gap:8px;align-items:center;font-size:12px;
color:var(--dim);padding:8px 0;justify-content:center}
@media(max-width:768px){body{font-size:13px;padding:8px}
table{font-size:12px}th,td{padding:3px 4px}
.hdr{flex-direction:column;align-items:flex-start;gap:4px}
.overflow-x{overflow-x:auto}}
</style>
</head>
<body>
<div class="hdr">
<h1>GoodTwin</h1>
<span class="stat">Runtime: <b id="runtime">--</b></span>
<span class="stat">Traffic: <b id="traffic">--</b></span>
<span class="stat">Packets: <b id="packets">--</b></span>
</div>

<div class="card">
<h2>Uplink</h2>
<div class="uplink-row" id="uplink">
<span class="dim">waiting...</span>
</div>
</div>

<div class="card">
<h2>Access Points</h2>
<div class="overflow-x">
<table><thead><tr>
<th>SSID</th><th>Band</th><th>Ch</th><th>Interface</th><th>Clients</th>
</tr></thead><tbody id="aps"></tbody></table>
</div></div>

<div class="card">
<h2>Connected Clients (<span id="client-count">0</span>)</h2>
<div class="overflow-x">
<table><thead><tr>
<th>MAC</th><th>IP</th><th>Host</th><th>AP</th><th>Signal</th>
<th>&#8595; RX</th><th>&#8593; TX</th><th>Time</th>
</tr></thead><tbody id="clients"></tbody></table>
</div></div>

<div class="card">
<h2>DNS Queries</h2>
<div class="dns-log" id="dns"></div>
</div>

<div class="status-bar">
<span><span class="dot sse" id="sse-dot"></span> <span id="sse-status">connecting...</span></span>
</div>

<script>
const $=id=>document.getElementById(id);
function fmtBytes(b){
if(b<1)return'0B';
const u=['B','KB','MB','GB','TB'];
let i=0;while(b>=1024&&i<u.length-1){b/=1024;i++}
return (i===0?b.toFixed(0):b.toFixed(1))+u[i];
}
function fmtRate(b){return b<1?'0B/s':fmtBytes(b)+'/s'}

let es=null,retryTimer=null;
function connect(){
if(es)es.close();
es=new EventSource('/api/events');
es.onopen=()=>{
$('sse-dot').className='dot sse';
$('sse-status').textContent='live';
};
es.onmessage=e=>{
try{update(JSON.parse(e.data))}catch(err){console.error(err)}
};
es.onerror=()=>{
$('sse-dot').className='dot down';
$('sse-status').textContent='reconnecting...';
es.close();
if(retryTimer)clearTimeout(retryTimer);
retryTimer=setTimeout(connect,3000);
};
}

function update(d){
$('runtime').textContent=d.runtime;
$('traffic').textContent=d.total_traffic;
$('packets').textContent=d.total_pkts.toLocaleString();

// Uplink
const u=d.uplink;
if(u.ok){
$('uplink').innerHTML=
'<span>'+u.iface+' &rarr; <b>'+esc(u.ssid)+'</b></span>'+
'<span class="dim">'+(u.signal?u.signal+' dBm':'')+'</span>'+
'<span>'+esc(u.ip)+'</span>'+
'<span class="badge up">&#9679; UP</span>';
}else{
$('uplink').innerHTML=
'<span>'+u.iface+'</span><span class="badge down">&#9679; DOWN</span>';
}

// APs
let ah='';
d.aps.forEach(a=>{
const cc=a.clients>0?'green':'dim';
ah+='<tr><td class="cyan">'+esc(a.ssid)+'</td><td>'+a.band+
'</td><td>'+a.channel+'</td><td>'+a.iface+
'</td><td class="'+cc+'">'+a.clients+'</td></tr>';
});
$('aps').innerHTML=ah;

// Clients
$('client-count').textContent=d.clients.length;
let ch='';
d.clients.forEach(c=>{
ch+='<tr><td class="dim">'+c.mac+'</td><td>'+c.ip+
'</td><td>'+esc(c.hostname)+'</td><td class="yellow">'+c.band+
'</td><td>'+(c.signal||'')+'</td><td class="green">'+fmtRate(c.rx_rate)+
'</td><td class="cyan">'+fmtRate(c.tx_rate)+
'</td><td class="dim">'+c.connected_time+'</td></tr>';
});
$('clients').innerHTML=ch||'<tr><td colspan="8" class="dim">Waiting for clients...</td></tr>';

// DNS
if(d.dns_queries&&d.dns_queries.length){
let dh='';
for(let i=d.dns_queries.length-1;i>=0&&i>=d.dns_queries.length-60;i--){
const q=d.dns_queries[i];
const short=q.ip.split('.').pop();
dh+='<div class="dns-row"><span class="dim">'+q.time+
'</span> <span class="dim">.'+short+'</span> '+esc(q.domain)+'</div>';
}
$('dns').innerHTML=dh;
}
}

function esc(s){
if(!s)return'';
const d=document.createElement('div');d.textContent=s;return d.innerHTML;
}

connect();
</script>
</body>
</html>'''


class _GoodTwinHTTPServer(ThreadingHTTPServer):
    """http server with shared state for handlers."""
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, addr, handler, config, monitor, start_time):
        self.gt_config = config
        self.gt_monitor = monitor
        self.gt_start_time = start_time
        self.gt_shutdown = False
        super().__init__(addr, handler)


class _WebHandler(BaseHTTPRequestHandler):
    """handles HTTP requests for the web dashboard."""

    def log_message(self, format, *args):
        pass  # don't pollute terminal dashboard

    def do_GET(self):
        if self.path == '/':
            self._serve_html()
        elif self.path == '/api/events':
            self._serve_sse()
        elif self.path == '/api/state':
            self._serve_json()
        else:
            self.send_error(404)

    def _serve_html(self):
        data = WEB_HTML.encode('utf-8')
        self.send_response(200)
        self.send_header('Content-Type', 'text/html; charset=utf-8')
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _serve_json(self):
        state = _build_web_state(self.server)
        data = json.dumps(state).encode('utf-8')
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _serve_sse(self):
        self.send_response(200)
        self.send_header('Content-Type', 'text/event-stream')
        self.send_header('Cache-Control', 'no-cache')
        self.send_header('Connection', 'keep-alive')
        self.send_header('Access-Control-Allow-Origin', '*')
        self.end_headers()
        try:
            while not self.server.gt_shutdown:
                state = _build_web_state(self.server)
                payload = f"data: {json.dumps(state)}\n\n".encode('utf-8')
                self.wfile.write(payload)
                self.wfile.flush()
                time.sleep(2)
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass


def _build_web_state(server):
    """serialize monitor state to JSON-friendly dict."""
    mon = server.gt_monitor
    cfg = server.gt_config
    elapsed = time.time() - server.gt_start_time

    clients = []
    for c in list(mon.clients.values()):
        band = ''
        for ap in cfg.aps:
            if ap.iface == c.ap_iface:
                band = '5G' if ap.band == '5GHz' else '2.4G'
        clients.append({
            'mac': c.mac, 'ip': c.ip,
            'hostname': c.hostname or '',
            'band': band,
            'signal': c.signal or 0,
            'rx_rate': c.rx_rate, 'tx_rate': c.tx_rate,
            'rx_bytes': c.rx_bytes, 'tx_bytes': c.tx_bytes,
            'connected_time': fmt_time(c.connected_time) if c.connected_time else '',
        })

    aps = []
    for ap in cfg.aps:
        n = sum(1 for c in mon.clients.values() if c.ap_iface == ap.iface)
        aps.append({
            'ssid': ap.ssid, 'band': ap.band,
            'channel': ap.channel, 'iface': ap.iface, 'clients': n,
        })

    dns = [{'time': t, 'ip': ip, 'domain': d}
           for t, ip, d in mon.dns_queries[-80:]]

    return {
        'runtime': fmt_time(elapsed),
        'total_rx': mon.total_rx, 'total_tx': mon.total_tx,
        'total_traffic': fmt_bytes(mon.total_rx + mon.total_tx),
        'total_pkts': mon.total_pkts,
        'uplink': {
            'ok': mon.uplink_ok, 'iface': cfg.uplink,
            'ssid': mon.uplink_ssid, 'signal': mon.uplink_signal,
            'ip': mon.uplink_ip,
        },
        'aps': aps, 'clients': clients, 'dns_queries': dns,
    }


class WebDashboard:
    """web dashboard server, runs in a background thread."""

    def __init__(self, config: Config, monitor: Monitor, port: int = 7372):
        self.config = config
        self.monitor = monitor
        self.port = port
        self.server: Optional[_GoodTwinHTTPServer] = None
        self._thread: Optional[threading.Thread] = None

    def start(self):
        self.server = _GoodTwinHTTPServer(
            ('0.0.0.0', self.port), _WebHandler,
            self.config, self.monitor, time.time()
        )
        self._thread = threading.Thread(
            target=self.server.serve_forever,
            daemon=True, name='goodtwin-web'
        )
        self._thread.start()

    def stop(self):
        if self.server:
            self.server.gt_shutdown = True
            self.server.shutdown()


# === cli argument parser =======================================

def parse_args():
    p = argparse.ArgumentParser(
        description='GoodTwin - Temporary AP Replacement with Traffic Monitoring',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            'Examples:\n'
            '  %(prog)s\n'
            '    Interactive wizard - detect adapters and configure step by step\n\n'
            '  %(prog)s --uplink wlan0 --ap-5g wlan1 --ssid-5g Home_5G '
            '--ap-2g wlan2 --ssid-2g Home_2G --password MyWiFiPass\n'
            '    Full CLI automation - no interactive prompts\n\n'
            '  %(prog)s --uplink wlan0 --ap-5g wlan1 --ssid-5g Home_5G '
            '--password MyPass --no-monitor --pcap\n'
            '    Single 5 GHz AP with PCAP capture, no dashboard\n'
        )
    )

    iface = p.add_argument_group('Interface assignment')
    iface.add_argument('--uplink', metavar='IFACE',
                       help='Interface for internet uplink (e.g., wlan0)')
    iface.add_argument('--ap-5g', metavar='IFACE',
                       help='Interface for 5 GHz access point')
    iface.add_argument('--ap-2g', metavar='IFACE',
                       help='Interface for 2.4 GHz access point')
    iface.add_argument('--vif', action='store_true',
                       help='Force VIF mode: run both APs on one adapter via virtual interfaces')

    wifi = p.add_argument_group('WiFi configuration')
    wifi.add_argument('--ssid-5g', metavar='SSID',
                      help='SSID for 5 GHz AP')
    wifi.add_argument('--ssid-2g', metavar='SSID',
                      help='SSID for 2.4 GHz AP')
    wifi.add_argument('--password', metavar='PASS',
                      help='WPA2 password (same for all APs, 8-63 chars)')
    wifi.add_argument('--channel-5g', metavar='CH', type=int,
                      help='Channel for 5 GHz AP (default: 36)')
    wifi.add_argument('--channel-2g', metavar='CH', type=int,
                      help='Channel for 2.4 GHz AP (default: 1)')
    wifi.add_argument('--country', metavar='CC',
                      help='Country code for regulatory domain (default: auto)')

    feat = p.add_argument_group('Features')
    feat.add_argument('--no-monitor', action='store_true',
                      help='Disable live monitoring dashboard')
    feat.add_argument('--pcap', nargs='?', const='_FLAG_', metavar='DIR',
                      help='Enable pcap capture (optional: output directory)')
    feat.add_argument('--no-dns-log', action='store_true',
                      help='Disable DNS query logging')
    feat.add_argument('--dns', metavar='SERVERS', default='8.8.8.8,1.1.1.1',
                      help='Upstream DNS servers, comma-separated (default: 8.8.8.8,1.1.1.1)')
    feat.add_argument('--no-web', action='store_true',
                      help='Disable web dashboard (default: enabled on port 7372)')
    feat.add_argument('--web-port', metavar='PORT', type=int, default=7372,
                      help='Web dashboard port (default: 7372)')

    return p.parse_args()

# === preflight checks ==========================================

def preflight():
    """make sure everything we need is here."""
    if os.geteuid() != 0:
        err('GoodTwin must be run as root')
        print(f'    Run with: {BOLD}sudo python3 goodtwin.py{W}')
        sys.exit(1)

    deps = ['hostapd', 'dnsmasq', 'tcpdump', 'iw', 'iptables']
    missing = [d for d in deps if not _which(d)]
    if missing:
        err(f'Missing dependencies: {", ".join(missing)}')
        print(f'    Install with: {BOLD}sudo apt install {" ".join(missing)}{W}')
        sys.exit(1)

def _which(cmd):
    """check if a command exists in PATH."""
    for d in os.environ.get('PATH', '/usr/sbin:/usr/bin:/sbin:/bin').split(':'):
        if os.path.isfile(os.path.join(d, cmd)):
            return True
    return False

# === main ======================================================

def main():
    banner()
    args = parse_args()
    preflight()

    # detect adapters
    info('Scanning wireless adapters...')
    adapters = detect_adapters()
    if not adapters:
        err('No wireless adapters found')
        sys.exit(1)

    # configure
    try:
        config = wizard(adapters, args)
    except KeyboardInterrupt:
        print()
        info('Cancelled.')
        sys.exit(0)

    # start services
    print()
    info(f'{BOLD}Starting services...{W}')
    print()
    svc = ServiceManager(config)

    # cleanup handler
    def handle_exit(*_):
        svc.cleanup()
        sys.exit(0)

    atexit.register(svc.cleanup)
    signal.signal(signal.SIGTERM, handle_exit)

    try:
        svc.setup()
    except Exception as e:
        err(f'Setup failed: {e}')
        svc.cleanup()
        sys.exit(1)

    print()
    ok(f'{G}{BOLD}GoodTwin is running!{W}')
    for ap in config.aps:
        ok(f'  {ap.ssid} ({ap.band}) on {ap.iface}')
    print()

    # monitor feeds both terminal and web dashboards
    monitor = Monitor(config)

    # web dashboard (background thread)
    web = None
    if not args.no_web:
        web = WebDashboard(config, monitor, port=args.web_port)
        try:
            web.start()
            ok(f'Web dashboard: {Cy}http://0.0.0.0:{args.web_port}{W}')
        except OSError as e:
            warn(f'Web dashboard failed to start: {e}')
            web = None

    # terminal dashboard or update loop
    try:
        if config.monitor:
            dashboard = Dashboard(config, monitor)
            time.sleep(1)
            dashboard.run()
        elif web:
            info(f'Terminal dashboard disabled. Web dashboard active. '
                 f'Press {BOLD}Ctrl+C{W} to shutdown.')
            while True:
                monitor.update()
                time.sleep(2)
        else:
            info(f'Press {BOLD}Ctrl+C{W} to shutdown.')
            while True:
                time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        if web:
            web.stop()
        svc.cleanup()


if __name__ == '__main__':
    main()

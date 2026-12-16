"""Disposable Flatpak Firefox launch model. No controller or profile mutations."""
import json
import os
from pathlib import Path
import re
import stat

from policy import settings

REF = 'app/org.mozilla.firefox/x86_64/stable'
START_URL = 'https://api.ipify.org/'
BROWSER_SECONDS = 120

# Same sandbox restrictions as the installed RC4 launcher. The profile and
# preferences are independent; only the network and resolver mode differ.
PREFLIGHT = r'''
set -eu
umask 077
current="$(readlink /proc/self/ns/net)"
if [ "$current" != "$PROBE_EXPECTED_NETNS" ] || [ "$current" = "$PROBE_HOST_NETNS" ]; then
    echo "ERROR: unexpected Flatpak network namespace"; exit 1
fi
interfaces="$(awk -F: 'NR>2 {gsub(/[[:space:]]/,"",$1); print $1}' /proc/net/dev | sort)"
if [ "$interfaces" != "$(printf 'lo\ntun0')" ]; then
    echo "ERROR: unexpected Flatpak interfaces"; exit 1
fi
if ! awk '$2=="00000000" {n++; if($1!="tun0") bad=1} END {exit n!=1 || bad}' /proc/net/route; then
    echo "ERROR: unexpected Flatpak IPv4 routes"; exit 1
fi
app_path="$(sed -n 's/^app-path=//p' /.flatpak-info)"
runtime_path="$(sed -n 's/^runtime-path=//p' /.flatpak-info)"
case "$app_path" in
    "$PROBE_PRIVATE_STORE"/app/org.mozilla.firefox/x86_64/stable/*/files) ;;
    *) echo "ERROR: unexpected Firefox deployment"; exit 1 ;;
esac
case "$runtime_path" in
    "$PROBE_PRIVATE_STORE"/runtime/*/x86_64/*/files) ;;
    *) echo "ERROR: unexpected runtime deployment"; exit 1 ;;
esac
if [ -S "$XDG_RUNTIME_DIR/bus" ] || [ -S /run/dbus/system_bus_socket ]; then
    echo "ERROR: D-Bus socket visible inside Flatpak"; exit 1
fi
case "$PROBE_AUDIO_PERMISSION" in
    yes)
        case "${PULSE_SERVER:-}" in
            unix:/run/flatpak/pulse/native|unix:"$XDG_RUNTIME_DIR/pulse/native")
                [ -S "${PULSE_SERVER#unix:}" ] ;;
            *) echo "ERROR: unexpected audio server inside Flatpak"; exit 1 ;;
        esac ;;
    no)
        if [ -S /run/flatpak/pulse/native ] || [ -S "$XDG_RUNTIME_DIR/pulse/native" ]; then
            echo "ERROR: unexpected audio socket inside Flatpak"; exit 1
        fi ;;
    *) exit 1 ;;
esac
export DBUS_SESSION_BUS_ADDRESS=unix:path=/nonexistent/bus
export DBUS_SYSTEM_BUS_ADDRESS=unix:path=/nonexistent/system_bus
locale -a | awk -v want="$LANG" '
    function norm(s) {s=tolower(s); gsub(/[-.]/,"",s); return s}
    norm($0)==norm(want) {found=1}
    END {exit !found}
'
printf '%s\n' "$current" > "$HOME/.tun-preflight"
echo "PASS: Flatpak preflight: exact TUN namespace, private deployment, no D-Bus"
exec firefox --no-remote --new-instance --profile "$FIREFOX_PROFILE" https://api.ipify.org/
'''


def require(ok, message):
    if not ok:
        raise ValueError(message)


def profile_settings(text):
    fields = text.splitlines()
    require(len(fields) == 7, 'Unexpected installed profile settings')
    _, _, timezone, locale, language, _, _ = fields
    require(re.fullmatch(r'[A-Za-z0-9_+/-]+', timezone)
            and re.fullmatch(r'[a-z]{2,3}_[A-Z]{2}\.UTF-8', locale)
            and re.fullmatch(r'[a-z]{2,3}(?:-[A-Z]{2})?', language),
            'Invalid installed desktop profile settings')
    return timezone, locale, language


def preferences(dns, mode, language, home):
    dns, mode = settings({'dns':dns, 'ip_mode':mode})
    port = '' if dns['port'] == 443 else ':'+str(dns['port'])
    return {
        'network.proxy.type': 0,
        'network.proxy.socks': '',
        'network.proxy.socks_port': 0,
        'network.proxy.socks_remote_dns': False,
        'network.proxy.socks5_remote_dns': False,
        'network.proxy.http': '',
        'network.proxy.ssl': '',
        'network.trr.mode': 3,
        'network.trr.uri': 'https://'+dns['host']+port+dns['path'],
        'network.trr.bootstrapAddr': dns['ip'],
        'network.trr.custom_uri': 'https://'+dns['host']+port+dns['path'],
        'network.trr.excluded-domains': '',
        'network.dns.disableIPv6': mode == 'ipv4',
        'network.dns.disablePrefetch': True,
        'network.prefetch-next': False,
        'network.http.speculative-parallel-limit': 0,
        'network.http.http3.enable': False,
        'network.captive-portal-service.enabled': False,
        'network.connectivity-service.enabled': False,
        'network.manage-offline-status': False,
        'media.peerconnection.enabled': False,
        'intl.accept_languages': language+(','+language.split('-')[0] if '-' in language else ''),
        'intl.locale.requested': language,
        'browser.shell.checkDefaultBrowser': False,
        'browser.startup.page': 0,
        'browser.startup.homepage': 'about:blank',
        'browser.aboutwelcome.enabled': False,
        'browser.download.folderList': 2,
        'browser.download.dir': str(home/'Downloads'),
        'browser.download.useDownloadDir': True,
        'datareporting.healthreport.uploadEnabled': False,
        'toolkit.telemetry.enabled': False,
    }


def prepare_home(home, dns, mode, language):
    for name in ('.config','.cache','.local/share','.local/state','Downloads','firefox'):
        (home/name).mkdir(mode=0o700,parents=True,exist_ok=False)
    prefs = preferences(dns,mode,language,home)
    path = home/'firefox/user.js'
    with path.open('x',encoding='utf-8') as stream:
        for key,value in prefs.items():
            stream.write(f'user_pref({json.dumps(key)}, {json.dumps(value)});\n')
    path.chmod(0o600)


def private_directory(path, uid):
    info = path.lstat()
    require(path.is_absolute() and path.resolve() == path
            and stat.S_ISDIR(info.st_mode) and info.st_uid == uid
            and not info.st_mode & 0o077, 'Unsafe private directory: '+str(path))
    return path


def desktop_env(audio):
    import pwd
    uid=os.getuid()
    runtime=Path('/run/user')/str(uid)
    display=os.environ.get('WAYLAND_DISPLAY','')
    require(uid != 0 and os.environ.get('XDG_RUNTIME_DIR') == str(runtime)
            and os.environ.get('XDG_SESSION_TYPE') == 'wayland'
            and re.fullmatch(r'wayland-[0-9]{1,4}',display)
            and (runtime/display).is_socket(), 'Valid Wayland session required')
    env={
        'HOME':pwd.getpwuid(uid).pw_dir,'USER':pwd.getpwuid(uid).pw_name,
        'LOGNAME':pwd.getpwuid(uid).pw_name,'PATH':'/usr/bin:/bin',
        'LANG':'C.UTF-8','XDG_RUNTIME_DIR':str(runtime),'WAYLAND_DISPLAY':display,
        'XDG_SESSION_TYPE':'wayland','DBUS_SESSION_BUS_ADDRESS':'unix:path='+str(runtime/'bus'),
    }
    if audio:
        require((runtime/'pulse/native').is_socket(),'Local audio socket unavailable')
        env['PULSE_SERVER']='unix:'+str(runtime/'pulse/native')
    return env


def flatpak_args(project, home, store, ns_id, host_ns, desktop, audio=False):
    timezone, locale, language = desktop
    args = ['/usr/bin/python3','-I','-B',str(project/'app/core/private-flatpak.py'),
            'run','--user','--sandbox','--share=network','--unshare=ipc',
            '--no-session-bus','--no-a11y-bus','--nosocket=x11',
            '--nosocket=fallback-x11','--nosocket=system-bus','--nosocket=session-bus',
            '--socket=wayland','--socket=pulseaudio' if audio else '--nosocket=pulseaudio',
            '--device=dri','--nofilesystem=host:reset',f'--filesystem={home}:rw',
            '--die-with-parent']
    values={
        'HOME':str(home),'XDG_CONFIG_HOME':str(home/'.config'),
        'XDG_CACHE_HOME':str(home/'.cache'),'XDG_DATA_HOME':str(home/'.local/share'),
        'XDG_STATE_HOME':str(home/'.local/state'),'TZ':timezone,'LANG':locale,
        'LC_ALL':locale,'LANGUAGE':language.replace('-','_')+':'+language.split('-')[0],
        'MOZ_ENABLE_WAYLAND':'1','GDK_BACKEND':'wayland',
        'PROBE_EXPECTED_NETNS':ns_id,'PROBE_HOST_NETNS':host_ns,
        'PROBE_PRIVATE_STORE':str(store),'PROBE_AUDIO_PERMISSION':'yes' if audio else 'no',
        'FIREFOX_PROFILE':str(home/'firefox'),
    }
    args += [f'--env={k}={v}' for k,v in values.items()]
    return args+[f'--cwd={home}','--command=sh',REF,'-c',PREFLIGHT]

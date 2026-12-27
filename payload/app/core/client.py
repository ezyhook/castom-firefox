#!/usr/bin/env python3
import argparse
import json
import os
import subprocess
import time
from pathlib import Path
import backend as b
import manage as m
from rpc import call
from proxies import Catalogue
from endpoint import prepare
from network_mode import start_fields
from browser_model import start_fields as browser_fields, browser_from_config


def runtime(name):
    path = Path(os.environ['XDG_RUNTIME_DIR'])
    if path != Path('/run/user') / str(os.getuid()):
        raise ValueError('Unexpected XDG_RUNTIME_DIR')
    return m.directory(path/('castom-firefox4-'+name))


def start(name):
    m.patched()
    ping = call('ping')
    if ping.get('version')!='5.5': raise ValueError('Install v5.5 controller first')
    path = runtime(name)
    with m.lock(path/'session.lock'):
        with m.lock(path/'network.lock'):
            m.idle(name)
            profile = b.read_profile(name)
            extension = {**start_fields(profile, ping), **browser_fields(profile, ping)}
            selected = browser_from_config(profile)
            if selected.key != 'firefox':
                result = b.run(['/usr/bin/python3','-I',b.HERE/'private-flatpak.py',
                                'verify-browser',selected.key],timeout=30)
                if result.returncode:
                    raise ValueError(result.stderr.strip() or result.stdout.strip())
            result = b.run(['/usr/bin/python3', b.HERE/'profile.py', 'prefs', name])
            if result.returncode:
                raise ValueError(result.stderr.strip() or result.stdout.strip())
            if os.environ.get('XDG_SESSION_TYPE') != 'wayland':
                raise ValueError('Wayland session required')
            catalogue=Catalogue()
            with catalogue.locked():
                item=catalogue.read().get(profile['upstream'])
                if item is None: raise ValueError('Choose a catalogue proxy in Edit before starting')
                if extension.get('udp_mode')=='uot-v2' and item.get('kind')!='SOCKS5':
                    raise ValueError('UDP requires a SOCKS5 proxy with UoT v2')
                secret=catalogue.keys().get(item['secret_id']) if item['auth'] else None
                endpoint=prepare(item,secret)
                print(call('start',name=name,endpoint=endpoint,gateway=profile['gateway'],dns=profile['dns'],ip_mode=profile['ip_mode'],wayland=os.environ.get('WAYLAND_DISPLAY',''),**extension),flush=True)
        # Same session lock as legacy v4/v5.1, kept until the service and all
        # remaining browser processes are gone. Controller also reaps independently.
        while True:
            s = call('session',name=name)
            if not s['browser_present'] and not s['managed']:
                break
            time.sleep(2)
        print('PASS: session ended and network cleaned',flush=True)


def main():
    os.umask(0o077)
    parser=argparse.ArgumentParser()
    parser.add_argument('action',choices=['ping','start','stop','status','journal','idle'])
    parser.add_argument('name',nargs='?')
    a=parser.parse_args()
    if a.action=='ping':
        print(json.dumps(call('ping')))
        return
    if not b.valid_name(a.name):
        raise ValueError('Invalid profile name')
    if a.action=='start':
        from update_guard import guard
        with guard(): start(a.name)
    elif a.action=='stop':
        with m.lock(runtime(a.name)/'network.lock'):
            print(call('stop',name=a.name))
    else:
        result=call(a.action,name=a.name)
        print(json.dumps(result,indent=2,ensure_ascii=False) if isinstance(result,dict) else result)

if __name__=='__main__':
    try:
        main()
    except (OSError,ValueError,KeyError,subprocess.SubprocessError) as e:
        raise SystemExit('ERROR: '+str(e))

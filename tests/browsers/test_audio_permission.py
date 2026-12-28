"""Offline profile and launcher argument tests; no real Flatpak or network."""
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest

import fresh_layout


@unittest.skipIf(os.getuid() == 0, 'Desktop user required')
class AudioPermission(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix='cf-audio-')
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.project = self.root/'candidate'
        fresh_layout.stage_project(self.project)
        self.core = self.project/'app/core'
        self.runtime = self.root/'runtime'
        self.runtime.mkdir(mode=0o700)
        # The real guard requires /run/user/UID. Redirect only the staged
        # test fixture to the temporary runtime; do not touch the live lock.
        guard = self.core/'update_guard.py'
        with guard.open('a') as stream:
            stream.write('\ndef runtime_directory(): return Path(os.environ["XDG_RUNTIME_DIR"])\n')
        (self.runtime/'pulse').mkdir()
        self.socket_fixture(self.runtime/'wayland-0')
        self.env = dict(os.environ, XDG_RUNTIME_DIR=str(self.runtime),
                        WAYLAND_DISPLAY='wayland-0', XDG_SESSION_TYPE='wayland',
                        CASTOM_HOST_NETNS='net:[1]', CASTOM_EXPECTED_NETNS='net:[2]',
                        PULSE_SERVER='tcp:192.0.2.1:4713', PYTHONDONTWRITEBYTECODE='1')
        self.python("""
from argparse import Namespace
from unittest.mock import patch
import profile
with patch.object(profile.subprocess,'check_output',return_value='en_US.utf8\\n'):
    for name, port, audio in [('silent',1105,None),('sound',1106,True)]:
        profile.create(Namespace(name=name,timezone='UTC',locale='en_US.UTF-8',
                       language='en-US',port=port,proxy='a'*32,audio=audio))
""")

    def socket_fixture(self, path):
        # A socket inode is enough for the simulated launch preflight.
        # Do not start a host audio service or even open a listening socket.
        os.mknod(path, stat.S_IFSOCK | 0o600)

    def python(self, script):
        result = subprocess.run([sys.executable,'-B','-c',script], cwd=self.core,
                                env=self.env, text=True, capture_output=True, timeout=30)
        self.assertEqual(result.returncode,0,result.stdout+result.stderr)

    def test_profile_permission_defaults_and_edits(self):
        self.python("""
from argparse import Namespace
from unittest.mock import patch
import backend, manage, profile
silent,home = profile.load('silent')
sound,_ = profile.load('sound')
assert 'audio' not in silent and sound['audio'] is True
assert backend.read_profile('silent')['audio'] is False
assert backend.read_profile('sound')['audio'] is True
for invalid in ('yes', 1, None, [], {}):
    try:
        profile.validate(dict(silent,audio=invalid),'silent')
    except ValueError:
        pass
    else:
        raise AssertionError('Invalid audio accepted')
assert profile.preferences(silent,home) == profile.preferences(dict(silent,audio=True),home)
assert profile.gateway(silent) == profile.gateway(dict(silent,audio=True))
args=Namespace(name='sound',timezone='UTC',locale='en_US.UTF-8',
               language='en-US',port=1106,proxy='a'*32)
with patch.object(manage,'validate_target'):
    manage.edit(profile,args)
    assert profile.load('sound')[0]['audio'] is True
    args.audio=False
    manage.edit(profile,args)
    assert 'audio' not in profile.load('sound')[0]
    args.audio=True
    manage.edit(profile,args)
    assert profile.load('sound')[0]['audio'] is True
for enabled, flag in [(True,'--audio'),(False,'--no-audio')]:
    assert backend.create_args('sound','UTC','en_US.UTF-8','en-US',
                               1106,'a'*32,audio=enabled)[-1] == flag
""")

    def argument_fixture(self):
        # Simulate the namespace identity and capture the final command instead
        # of executing Flatpak. This only tests the launcher's argument policy.
        fake = self.root/'bin'
        fake.mkdir()
        readlink = fake/'readlink'
        readlink.write_text('#!/bin/sh\nif [ "$1" = /proc/self/ns/net ]; then echo "net:[2]"; else exec /usr/bin/readlink "$@"; fi\n')
        readlink.chmod(0o700)
        self.env['PATH'] = str(fake)+':/usr/bin:/bin'
        (self.core/'private-flatpak.py').write_text("""
import json, os, sys
if sys.argv[1:] == ['store-path']:
    print('/fixture/private-store')
else:
    print('ARGV='+json.dumps(sys.argv[1:]))
    print('PULSE='+os.environ.get('PULSE_SERVER',''))
""")

    def launch(self, name):
        return subprocess.run(['/usr/bin/bash',str(self.core/'launch-netns.sh'),name],
                              text=True,env=self.env,capture_output=True,timeout=20)

    def test_flatpak_arguments_and_missing_local_socket(self):
        self.argument_fixture()
        silent=self.launch('silent')
        self.assertEqual(silent.returncode,0,silent.stdout+silent.stderr)
        args=json.loads(next(l[5:] for l in silent.stdout.splitlines() if l.startswith('ARGV=')))
        self.assertIn('--nosocket=pulseaudio',args)
        self.assertNotIn('--socket=pulseaudio',args)
        self.assertIn('PULSE=\n',silent.stdout)
        missing=self.launch('sound')
        self.assertNotEqual(missing.returncode,0)
        self.assertIn('local PulseAudio/PipeWire-Pulse socket not found',missing.stdout)
        self.assertNotIn('ARGV=',missing.stdout)
        self.socket_fixture(self.runtime/'pulse/native')
        sound=self.launch('sound')
        self.assertEqual(sound.returncode,0,sound.stdout+sound.stderr)
        args=json.loads(next(l[5:] for l in sound.stdout.splitlines() if l.startswith('ARGV=')))
        self.assertIn('--socket=pulseaudio',args)
        self.assertNotIn('--nosocket=pulseaudio',args)
        self.assertIn('PULSE=unix:'+str(self.runtime/'pulse/native'),sound.stdout)
        for flag in ('--sandbox','--share=network','--nosocket=system-bus',
                     '--nosocket=session-bus','--nofilesystem=host:reset'):
            self.assertIn(flag,args)
        self.assertIn('--env=PROBE_AUDIO_PERMISSION=yes',args)


if __name__ == '__main__':
    unittest.main(verbosity=2)

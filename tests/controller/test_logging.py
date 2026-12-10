import hashlib
import shutil
import socket
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path
from test_audit import i, d

HERE=Path(__file__).resolve().parent

class LoggingTests(unittest.TestCase):
    def test_only_logging_and_api_changed(self):
        data=(HERE/'system/daemon.py').read_text()
        self.assertEqual(data.count("'/usr/bin/socat',"),2)
        self.assertNotIn("'/usr/bin/socat','-d','-d',",data)
        restored=data.replace("'/usr/bin/socat',","'/usr/bin/socat','-d','-d',").replace("'relay_logging':'warning-v1',",'')
        self.assertEqual(hashlib.sha256(restored.encode()).hexdigest(),i.OLD)

    @unittest.skipUnless(shutil.which('socat'),'socat missing')
    def test_real_relay_transfer_and_notices(self):
        with tempfile.TemporaryDirectory() as td:
            for flags in (['-d','-d'],[]):
                path=str(Path(td)/('verbose' if flags else 'quiet'))
                with socket.socket(socket.AF_UNIX) as server:
                    server.bind(path);server.listen(1);server.settimeout(4)
                    def echo():
                        with server.accept()[0] as c:
                            c.settimeout(3)
                            data=c.recv(4096)
                            c.sendall(data)
                    thread=threading.Thread(target=echo,daemon=True);thread.start()
                    result=subprocess.run(['socat',*flags,'-','UNIX-CONNECT:'+path],input=b'castom relay test\n',capture_output=True,timeout=6)
                    thread.join(5)
                    self.assertFalse(thread.is_alive())
                    self.assertEqual(result.returncode,0,result.stderr)
                    self.assertEqual(result.stdout,b'castom relay test\n')
                    self.assertEqual(b' N ' in result.stderr,bool(flags),result.stderr)

    @unittest.skipUnless(shutil.which('socat'),'socat missing')
    def test_real_error_still_logged(self):
        with tempfile.TemporaryDirectory() as td:
            result=subprocess.run(['socat','-','UNIX-CONNECT:'+str(Path(td)/'missing')],input=b'',capture_output=True,timeout=5)
            self.assertNotEqual(result.returncode,0)
            self.assertIn(b' E ',result.stderr)

if __name__=='__main__':unittest.main()

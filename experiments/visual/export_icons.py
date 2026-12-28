#!/usr/bin/env python3
"""Export the reviewed scalable Network Tunnel artwork using Inkscape.

Development utility only. Does not install icons or touch a deployment.
"""
import argparse
from pathlib import Path
import struct
import subprocess

ROOT=Path(__file__).resolve().parents[2]
SOURCE=ROOT/'payload/app/ui/icons'
NAMES=('Manager','Profile.Firefox','Profile.LibreWolf')
SIZES=(16,24,32,48,64,128,256,512)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('output',type=Path,help='New empty output directory')
    args=parser.parse_args()
    output=args.output.resolve()
    # Do not silently overwrite a checkout or pre-existing export.
    if output.exists():
        raise SystemExit('Choose a new output directory')
    output.mkdir(parents=True)
    for name in NAMES:
        icon='io.github.castomfirefox.'+name
        for size in SIZES:
            target=output/f'{size}x{size}'/'apps'/(icon+'.png')
            target.parent.mkdir(parents=True,exist_ok=True)
            subprocess.run(['inkscape',str(SOURCE/(icon+'.svg')),
                            '--export-filename='+str(target),
                            '--export-width='+str(size),'--export-height='+str(size)],
                           check=True,timeout=60)
            header=target.read_bytes()[:26]
            if (header[:8]!=b'\x89PNG\r\n\x1a\n' or
                    struct.unpack('>II',header[16:24])!=(size,size) or header[25]!=6):
                raise ValueError('Unexpected PNG dimensions or alpha format: '+str(target))
    print('PASS: exported 24 transparent-size PNG resources')
    print('Some renderers may produce different PNG byte encodings; review and pin exact files before shipping.')


if __name__=='__main__':
    main()

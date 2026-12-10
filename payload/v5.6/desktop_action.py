#!/usr/bin/env python3
import os,sys
os.environ["PYTHONDONTWRITEBYTECODE"]="1"
from pathlib import Path
p=Path(__file__).resolve().parent.parent/"app/ui/desktop_action.py"
os.execv("/usr/bin/python3",["/usr/bin/python3",str(p),*sys.argv[1:]])

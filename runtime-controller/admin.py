#!/usr/bin/env python3
"""Reserved runtime administrator entry point. Never authorize a mutable binary."""

if __name__ == '__main__':
    raise SystemExit('ERROR: persistent runtime binary updates are not enabled in this candidate')

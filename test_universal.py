#!/usr/bin/env python3
"""Source-only compatibility entry point for the unchanged installer."""
import runpy

if __name__ == "__main__":
    runpy.run_module("tests.legacy.test_universal", run_name="__main__", alter_sys=True)

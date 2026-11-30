"""Frozen entry point for the Switch Upgrade Console."""

import multiprocessing
import sys

from dashboard import main

if __name__ == "__main__":
    multiprocessing.freeze_support()
    sys.exit(main(sys.argv[1:]))

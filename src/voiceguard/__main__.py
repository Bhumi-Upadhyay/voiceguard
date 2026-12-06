import sys

from .main import main

if __name__ == "__main__":  # guard needed: Windows/macOS multiprocessing re-imports this module
    sys.exit(main())
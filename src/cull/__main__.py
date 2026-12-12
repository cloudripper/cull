"""`python3 -m cull scan <path>`, the same entry point as the `cull` command."""
import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main(prog="python3 -m cull"))

"""Full solve script for Blinds (bi0sCTF 2026).

Combines both halves of the flag:
1. Prefix half from inverting the Frida QuickJS hook (part1_javascript_hook.py).
2. Suffix half from inverting the native C PLT hooks (part2_native_hooks.py).

Usage:
    python solve.py [native_library.so | blinds.apk]
"""

import sys
from pathlib import Path

from part1_javascript_hook import recover_prefix
from part2_native_hooks import recover_suffix


def main() -> int:
    default_so = Path(__file__).with_name("native_library.so")
    target = Path(sys.argv[1]) if len(sys.argv) > 1 else default_so
    print(recover_prefix() + recover_suffix(target))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

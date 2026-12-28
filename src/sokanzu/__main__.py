"""The `sokanzu` command: `python -m sokanzu <command> [args]`.

sync                         the daily map, paths, DefectDojo import, Strix hints and path pictures (sync.py)
reason                       the weekly ranking and checked explanations (reasoner.py)
fetch-dump                   the reader's init container: the newest dump from the bucket (fetch_dump.py)
token <cluster> <profile>    the kubeconfig exec plugin the sync writes for each cluster (sync.eks_token)
cartography <args>           the Cartography CLI with the sync's workarounds (sync.run_cartography)
version                      print the version
"""

import json
import logging
import sys

from sokanzu import __version__

USAGE = __doc__.split("\n", 2)[2]


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    command, args = (argv[0], argv[1:]) if argv else ("", [])
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    if command == "sync" and not args:
        from sokanzu import sync

        return sync.main()
    if command == "reason" and not args:
        from sokanzu import reasoner

        return reasoner.main()
    if command == "fetch-dump" and not args:
        from sokanzu import fetch_dump

        return fetch_dump.main()
    if command == "token" and len(args) == 2:
        from sokanzu import sync

        print(json.dumps(sync.eks_token(*args)))
        return 0
    if command == "cartography":
        from sokanzu import sync

        sync.run_cartography(args)
    if command == "version" and not args:
        print(__version__)
        return 0
    print(f"usage: sokanzu <command>\n\n{USAGE}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())

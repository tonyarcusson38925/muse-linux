"""CLI entrypoint for muse-linux."""

from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

from .assets import ensure_assets
from .ipc import send_ipc_uri


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="muse-linux", description="Meta Muse Linux desktop client")
    parser.add_argument("--extract-from", type=Path, help="Extract assets from Muse DMG, MSIX, Msixbundle, or directory")
    parser.add_argument("--devtools", action="store_true", help="Enable WebKitGTK developer extras")
    parser.add_argument("--offline-preview", action="store_true", help="Launch Hatch UI shell without requiring login")
    parser.add_argument("--smoke-test", action="store_true", help="Run automated WebKitGTK boot smoke test and exit")
    parser.add_argument("--live-smoke-test", action="store_true", help="Run live WebKitGTK smoke test using saved session cookies")
    parser.add_argument("--smoke-timeout", type=int, default=8, help="Smoke test timeout in seconds")
    parser.add_argument("--uri", type=str, help="Handle or forward a hatch:// or endo-window:// deep link")
    parser.add_argument("uri_pos", nargs="?", help="Optional hatch:// or endo-window:// deep link")
    parser.add_argument("--verbose", action="store_true", help="Enable debug logging")
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    logging.getLogger("httpcore").setLevel(logging.WARNING)
    logging.getLogger("httpx").setLevel(logging.INFO)

    uri = args.uri or args.uri_pos
    if uri and send_ipc_uri(uri):
        return 0

    bundle = ensure_assets(source=args.extract_from)
    if args.extract_from and not (args.offline_preview or args.smoke_test or args.live_smoke_test):
        print(f"Extracted Muse frontend assets to {bundle.root}")
        return 0

    from .ui.app import MuseApplication

    is_offline = args.offline_preview or args.smoke_test
    app = MuseApplication(
        bundle,
        devtools=args.devtools,
        offline_preview=is_offline,
        smoke_test=args.smoke_test or args.live_smoke_test,
        smoke_timeout_sec=args.smoke_timeout,
    )
    app.run([])
    return app.smoke_exit_code


if __name__ == "__main__":
    sys.exit(main())

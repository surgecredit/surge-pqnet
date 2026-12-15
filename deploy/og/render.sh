#!/bin/bash
# Renders the preview card and touch icon with headless Chrome. Run on a laptop, commit the PNGs.
set -euo pipefail
cd "$(dirname "$0")/../.."
C="${CHROME:-/Applications/Google Chrome.app/Contents/MacOS/Google Chrome}"
"$C" --headless=new --disable-gpu --hide-scrollbars --force-device-scale-factor=1 --window-size=1200,630 --screenshot=web/og.png "file://$PWD/deploy/og/card.html"
"$C" --headless=new --disable-gpu --hide-scrollbars --force-device-scale-factor=1 --window-size=180,180 --screenshot=web/apple-touch-icon.png "file://$PWD/deploy/og/icon.html"

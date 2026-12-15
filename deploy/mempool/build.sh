# Run as root on the box: build the explorer image from a pinned commit of the fork.
# surgecredit/rbitcoin-space branch surge/pqnet-p2mr: upstream 0.6.0 plus P2MR labels and tags.
set -eu
REV=ee28534fe10e1a962861c78a6f198129be14d8be
D=/opt/rbitcoin-space
[ -d $D/.git ] || git clone -q https://github.com/surgecredit/rbitcoin-space.git $D
git -C $D fetch -q origin && git -C $D checkout -q --detach $REV
docker build -q -f $D/Dockerfile.pqnet -t pqnet-rbs:${REV:0:7} $D

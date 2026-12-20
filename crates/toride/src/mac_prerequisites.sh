# Invoked by Toride under one macOS authorization. No cask runs as root.
set -eu
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
umask 022
if [ -n "$2" ]; then
    stage=$(mktemp -d /private/var/tmp/toride.XXXXXXXX)
    trap 'rm -f "$stage/Homebrew.pkg"; rmdir "$stage"' EXIT
    cp "$2" "$stage/Homebrew.pkg"
    cd "$stage"
    printf '%s  Homebrew.pkg\n' "$3" | shasum -a 256 -c -
    pkgutil --check-signature "$stage/Homebrew.pkg"
    spctl -a -t install "$stage/Homebrew.pkg"
fi
if [ -n "$1" ]; then
    softwareupdate --install "$1"
    xcode-select -p
    xcrun --find git
fi
if [ -n "$2" ]; then
    installer -pkg "$stage/Homebrew.pkg" -target /
fi

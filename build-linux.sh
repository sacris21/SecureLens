#!/bin/sh
set -eu
cd "$(dirname "$0")"
version=$(sed -n 's/^AppVersion=//p' installer.iss)
echo "$version" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$'
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
app=$root/usr/share/securelens
mkdir -p "$root/DEBIAN" "$root/usr/bin" "$app/examples" "$root/usr/share/applications" "$root/usr/share/doc/securelens"
chmod 755 "$root"
cat > "$root/DEBIAN/control" <<META
Package: securelens
Version: $version
Architecture: all
Maintainer: sacris21 <sacris21@users.noreply.github.com>
Section: utils
Priority: optional
Depends: python3 (>= 3.11), python3-tk
Homepage: https://github.com/sacris21/SecureLens
Description: Offline SSH and Windows authentication log review
META
install -m 644 desktop.py securelens.py dashboard.html "$app/"
install -m 644 examples/demo.log "$app/examples/"
install -m 644 LICENSE "$root/usr/share/doc/securelens/copyright"
for name in desktop securelens; do
 launcher=$root/usr/bin/securelens
 if [ "$name" = securelens ]; then launcher=$launcher-cli; fi
 printf '%s\n' '#!/bin/sh' "exec /usr/bin/python3 -E -s -B /usr/share/securelens/$name.py \"\$@\"" > "$launcher"
 chmod 755 "$launcher"
done
cat > "$root/usr/share/applications/securelens.desktop" <<META
[Desktop Entry]
Type=Application
Name=SecureLens
Comment=Review authentication logs locally
Comment[es]=Revisa registros de acceso en local
Exec=/usr/bin/securelens
Icon=system-search
Terminal=false
Categories=Utility;
META
dpkg-deb --root-owner-group --build "$root" SecureLens-Linux-all.deb

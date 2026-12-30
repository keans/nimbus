#!/bin/sh
# Builds and signs the apt repository (ADR-0073) in a directory whose
# pool/main/n/nimbus/ holds the deb packages to publish. Writes the
# indexes under dists/stable/ and the public signing key as nimbus.gpg.
# Signs with the only secret key in the GnuPG keyring, or with
# APT_SIGNING_KEY_ID if set. Needs apt-ftparchive (apt-utils) and gpg.
#   packaging/apt-repo.sh public/apt
set -eu
repo=$1
suite=stable component=main archs="amd64 arm64"

cd "$repo"
ls pool/$component/n/nimbus/*.deb >/dev/null

key=${APT_SIGNING_KEY_ID:-}
if [ -z "$key" ]; then
	key=$(gpg --batch --list-secret-keys --with-colons | awk -F: '$1 == "fpr" { print $10; exit }')
	[ -n "$key" ] || { echo "no secret key in the GnuPG keyring" >&2; exit 1; }
fi

rm -rf dists
for arch in $archs; do
	dir=dists/$suite/$component/binary-$arch
	mkdir -p "$dir"
	apt-ftparchive --arch "$arch" packages pool > "$dir/Packages"
	gzip -9kn "$dir/Packages"
done

apt-ftparchive \
	-o APT::FTPArchive::Release::Origin=Nimbus \
	-o APT::FTPArchive::Release::Label=Nimbus \
	-o APT::FTPArchive::Release::Suite=$suite \
	-o APT::FTPArchive::Release::Codename=$suite \
	-o APT::FTPArchive::Release::Architectures="$archs" \
	-o APT::FTPArchive::Release::Components=$component \
	-o APT::FTPArchive::Release::Description="Nimbus releases" \
	release "dists/$suite" > release.tmp
mv release.tmp "dists/$suite/Release"

gpg --batch --yes --local-user "$key" --clearsign -o "dists/$suite/InRelease" "dists/$suite/Release"
gpg --batch --yes --local-user "$key" --armor --detach-sign -o "dists/$suite/Release.gpg" "dists/$suite/Release"
gpg --batch --yes --export "$key" > nimbus.gpg

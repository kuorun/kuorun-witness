#!/bin/sh
# Print the licences and notices of everything linked into the binaries.
#   sh scripts/licenses.sh > THIRD_PARTY_LICENSES
set -eu
export LC_ALL=C
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -r "$work"' EXIT

# One line per file: its digest, the module and version, and its path.
{
	go list -deps -f '{{with .Module}}{{if .Version}}{{.Path}} {{.Version}} {{.Dir}} {{$.Dir}}{{end}}{{end}}' ./cmd/... | sort -u |
		while read -r module version root dir; do
			for folder in "$root" "$dir"; do
				for file in "$folder"/LICENSE* "$folder"/NOTICE*; do
					test -f "$file" || continue
					echo "$(sha256sum < "$file" | cut -d' ' -f1) $module@$version${folder#"$root"} $file"
				done
			done
		done
	file=$(go env GOROOT)/LICENSE
	echo "$(sha256sum < "$file" | cut -d' ' -f1) Go-standard-library $file"
} | sort -u > "$work/files"

echo "Licences of the software linked into the kuorun and kuorun-journal binaries"
cut -d' ' -f1 "$work/files" | uniq | while read -r digest; do
	grep "^$digest " "$work/files" | cut -d' ' -f2 | sort -u > "$work/names"
	echo "$(head -1 "$work/names") $digest"
done | sort | while read -r _ digest; do
	printf '\n%s\n\n' "================================================================"
	grep "^$digest " "$work/files" | cut -d' ' -f2 | sort -u
	printf '\n%s\n\n' "----------------------------------------------------------------"
	cat "$(grep -m1 "^$digest " "$work/files" | cut -d' ' -f3)"
done

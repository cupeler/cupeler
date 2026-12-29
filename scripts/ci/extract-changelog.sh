#!/bin/sh
# Extracts the release notes body for VERSION from CHANGELOG.md.
#
#   scripts/ci/extract-changelog.sh VERSION [CHANGELOG_PATH]
#
# Matches lines starting literally with `## [<VERSION>]` where the remainder
# is empty or begins with a space (e.g. `## [0.1.0]` or
# `## [0.1.0] - 2026-12-29`), without interpreting VERSION as a regex.
# Collects lines until the next `## [` heading or EOF, trims leading and
# trailing blank lines, prints the body to stdout, and exits non-zero if
# the section is missing or empty.
set -eu

version=${1:?version required}
changelog=${2:-CHANGELOG.md}

if [ ! -f "$changelog" ]; then
    echo "extract-changelog: file not found: $changelog" >&2
    exit 1
fi

awk -v ver="$version" '
BEGIN {
    prefix = "## [" ver "]"
    plen = length(prefix)
    in_section = 0
    found = 0
    count = 0
}
{
    if (!in_section) {
        if (substr($0, 1, plen) == prefix && (length($0) == plen || substr($0, plen + 1, 1) == " ")) {
            in_section = 1
            found = 1
        }
        next
    }
    if (substr($0, 1, 4) == "## [") {
        exit 0
    }
    lines[++count] = $0
}
END {
    if (!found) {
        print "extract-changelog: section not found for version [" ver "]" > "/dev/stderr"
        exit 1
    }
    first = 1
    while (first <= count && lines[first] ~ /^[[:space:]]*$/) {
        first++
    }
    last = count
    while (last >= first && lines[last] ~ /^[[:space:]]*$/) {
        last--
    }
    if (first > last) {
        print "extract-changelog: section is empty for version [" ver "]" > "/dev/stderr"
        exit 1
    }
    for (i = first; i <= last; i++) {
        print lines[i]
    }
}
' "$changelog"

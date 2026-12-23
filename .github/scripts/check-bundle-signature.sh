#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C

fail() {
    printf '::error::%s\n' "$1" >&2
    exit 1
}

if [[ $# != 2 ]]; then
    printf '::error::Usage: %s <bundle> <expected-sha256-fingerprint>\n' "$0" >&2
    exit 2
fi
bundle=$1
expected=$(printf '%s' "$2" | tr -d ':' | tr '[:lower:]' '[:upper:]')
[[ $expected =~ ^[0-9A-F]{64}$ ]] || fail "Expected a SHA-256 fingerprint of 64 hex digits"
expected=$(printf '%s\n' "$expected" | sed 's/../&:/g; s/:$//')

tmp=$(mktemp -d) || fail "Cannot create a temporary directory"
trap 'rm -rf "$tmp"' EXIT
english=(-J-Duser.language=en -J-Duser.country=US)

unzip -Z1 "$bundle" > "$tmp/entries" || fail "Cannot list entries in $bundle"
counts=$(awk -F/ '
    NF != 2 || toupper($1) != "META-INF" { next }
    toupper($2) ~ /^SIG-/ { sig++ }
    toupper($2) ~ /^.+\.SF$/ { sf++ }
    toupper($2) ~ /^.+\.(RSA|EC|DSA)$/ { blocks++ }
    END { print sf+0, blocks+0, sig+0 }
' "$tmp/entries")
read -r sf blocks sig <<< "$counts"
# jarsigner can exempt SIG-* files from its unsigned-entry check.
(( sig == 0 )) || fail "$bundle contains an unsupported META-INF/SIG-* entry"
(( sf <= 1 && blocks <= 1 )) || fail "$bundle has more than one signer"
(( sf == 1 && blocks == 1 )) || fail "$bundle carries no signature"

# keytool also reads the signed entries, so it can detect a changed payload here.
if ! keytool "${english[@]}" -printcert -rfc -jarfile "$bundle" > "$tmp/signers" 2>&1; then
    cat "$tmp/signers" >&2
    fail "Cannot read the signer certificate from $bundle"
fi
if ! awk '
    /^Signer #[0-9]+:/ { signers++ }
    /^-----BEGIN CERTIFICATE-----$/ { certs++; pem=1 }
    pem { print }
    /^-----END CERTIFICATE-----$/ { pem=0 }
    END { exit !(signers == 1 && certs == 1) }
' "$tmp/signers" > "$tmp/upload.pem"; then
    fail "$bundle must have exactly one signer and one certificate"
fi

fingerprint=$(openssl x509 -in "$tmp/upload.pem" -noout -fingerprint -sha256) ||
    fail "Cannot compute the upload certificate fingerprint"
actual=${fingerprint#*=}
[[ $actual == "$expected" ]] ||
    fail "Upload certificate SHA-256 mismatch: expected $expected, got $actual"

# The upload certificate is self-signed. Trust only the pinned certificate and name
# its alias so strict verification requires it on every payload entry.
store=(-keystore "$tmp/trust.p12" -storetype PKCS12 -storepass temporary)
keytool "${english[@]}" -importcert -noprompt "${store[@]}" -alias upload \
    -file "$tmp/upload.pem" > "$tmp/import" 2>&1 || fail "Cannot import the pinned upload certificate"

status=0
jarsigner "${english[@]}" -verify -strict -verbose "${store[@]}" "$bundle" upload \
    > "$tmp/verification" 2>&1 || status=$?
if (( status != 0 )) || ! grep -Fxq 'jar verified.' "$tmp/verification"; then
    # Keep unsigned rows (?) and errors. AGP writes the signature last, so the
    # JarInputStream warning can repeat for every signed entry.
    awk '
        /^[ smkX]*[?] +[0-9]+ / { print "Unsigned entry:", $0 }
        /^Error:/ { errors=1 }
        /^$/ { errors=0 }
        errors || /^(jarsigner|WARNING):/ { print }
    ' "$tmp/verification" >&2

    reason=""
    if (( status & 16 )); then reason+=" The bundle has entries the signature does not cover."; fi
    if (( status & 32 )); then reason+=" The bundle has entries not signed by the pinned certificate."; fi
    if (( status & 4 )); then reason+=" There is a certificate or chain problem."; fi
    fail "$bundle failed strict signature verification (jarsigner exit $status).$reason"
fi

printf 'OK: %s is signed only by %s, every entry covered\n' "$bundle" "$actual"

#!/bin/sh
# Regenerate safety-number.json from the profile spec, independently of the Rust core.
#
# Usage: sh test-vectors/gen_safety_number.sh > test-vectors/safety-number.json
# Needs only POSIX sh, xxd, base64 and sha256sum (or `shasum -a 256`).
#
# All keys are synthetic. The "random" pair was drawn once from /dev/urandom and
# is fixed here so the file is reproducible; no key belongs to any real device.
set -eu

LABEL='oqulta-mls-profile/0.1 safety-number'

if command -v sha256sum >/dev/null 2>&1; then
  sha256() { sha256sum | cut -d' ' -f1; }
else
  sha256() { shasum -a 256 | cut -d' ' -f1; }
fi

repeat_hex() { # repeat_hex BYTE COUNT
  i=0; out=''
  while [ "$i" -lt "$2" ]; do out="$out$1"; i=$((i + 1)); done
  printf '%s' "$out"
}

range_hex() { # range_hex FROM TO (inclusive)
  i=$1; out=''
  while [ "$i" -le "$2" ]; do out="$out$(printf '%02x' "$i")"; i=$((i + 1)); done
  printf '%s' "$out"
}

b64url() { # hex in, unpadded base64url out
  printf '%s' "$1" | xxd -r -p | base64 | tr -d '\n=' | tr '+/' '-_'
}

safety_number() { # safety_number HEX_A HEX_B
  # Keys sorted bytewise (equal-length lowercase hex sorts the same way).
  if [ "$(printf '%s\n%s\n' "$1" "$2" | LC_ALL=C sort | head -n1)" = "$1" ]; then
    lo=$1; hi=$2
  else
    lo=$2; hi=$1
  fi
  material="$(printf '%08x' $((${#lo} / 2)))$lo$(printf '%08x' $((${#hi} / 2)))$hi"
  label_hex=$(printf '%s' "$LABEL" | xxd -p | tr -d '\n')
  digest=''
  for block in 00 01; do
    digest="$digest$(printf '%s%s%s' "$label_hex" "$block" "$material" | xxd -r -p | sha256)"
  done
  # First 60 bytes as 12 chunks of 5 bytes (10 hex digits), each mod 100000.
  i=0; out=''
  while [ "$i" -lt 12 ]; do
    chunk=$(printf '%s' "$digest" | cut -c$((i * 10 + 1))-$((i * 10 + 10)))
    out="$out$(printf '%05d' $((0x$chunk % 100000))) "
    i=$((i + 1))
  done
  printf '%s' "${out% }"
}

vector() { # vector NOTE HEX_A HEX_B LAST
  printf '    {\n'
  printf '      "note": "%s",\n' "$1"
  printf '      "key_a_hex": "%s",\n' "$2"
  printf '      "key_b_hex": "%s",\n' "$3"
  printf '      "key_a_b64url": "%s",\n' "$(b64url "$2")"
  printf '      "key_b_b64url": "%s",\n' "$(b64url "$3")"
  printf '      "safety_number": "%s"\n' "$(safety_number "$2" "$3")"
  if [ "$4" = last ]; then printf '    }\n'; else printf '    },\n'; fi
}

cat <<EOF
{
  "name": "SecureCore safety number test vectors",
  "profile": "oqulta-mls-profile/0.2 (label unchanged from 0.1)",
  "algorithm": "keys sorted bytewise; material = for each key: u32 big-endian length || key; for block in [0,1]: SHA-256(label || block || material); first 60 bytes as 12 chunks of 5 bytes, each big-endian integer mod 100000, zero-padded to 5 digits, joined by single spaces",
  "label": "$LABEL",
  "source": "computed by test-vectors/gen_safety_number.sh, an independent shell implementation of the profile spec; all keys are synthetic; must equal securecore_core::verify::safety_number on every platform",
  "vectors": [
EOF
vector "synthetic: random 32-byte keys (fixed in the generator)" \
  b86ab1f28031b68eec1002b6329ac75d5e96336c0e4b96ed38693613a67f05c6 \
  51a02951d2f861d43e62910bf12844b5d7ceb341aedbd1bb6c68bd89c618653f more
vector "synthetic: 32 x 0x01 and 32 x 0x02" "$(repeat_hex 01 32)" "$(repeat_hex 02 32)" more
vector "synthetic: bytes 0..31 and 32..63" "$(range_hex 0 31)" "$(range_hex 32 63)" more
vector "synthetic: key_a > key_b (order must not matter)" "$(repeat_hex ff 32)" "$(repeat_hex 00 32)" last
printf '  ]\n}\n'

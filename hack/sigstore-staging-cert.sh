#!/usr/bin/env bash
# SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
# SPDX-License-Identifier: Apache-2.0

# Asks Sigstore's staging Fulcio for a signing certificate with a Carabiner
# token, and shows what the certificate says: the identity it names and the
# extensions Fulcio made of the token's claims. Nothing is signed and no
# transparency log entry is made beyond the certificate's own (staging CT).
#
# The token is one whose audience is "sigstore", read from a file or from
# standard input; it is never printed. To get one for yourself:
#
#   cbn auth login
#   cbn auth exchange --audience sigstore | hack/sigstore-staging-cert.sh
#
# A repository's token, the one that carries what a build was, is only to
# be had inside one of its pipeline jobs: the sigstore-staging-cert
# workflow gets one and runs this.
#
# FULCIO_URL names another Fulcio (default: staging). KEEP_CERT names a
# file to leave the certificate in.
set -euo pipefail

FULCIO_URL="${FULCIO_URL:-https://fulcio.sigstage.dev}"
work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT
umask 077

# The token: the first thing in the input that has a JWT's shape, so the
# output of "cbn auth exchange" can be given as it is.
token="$(cat "${1:-/dev/stdin}" | grep -oE 'eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+' | head -1 || true)"
[ -n "${token}" ] || { echo "no token in the input" >&2; exit 1; }

decode() { python3 -c 'import sys,base64,json; print(json.dumps(json.loads(base64.urlsafe_b64decode(sys.argv[1]+"===")), indent=2))' "$1"; }
header="$(decode "$(echo "${token}" | cut -d. -f1)")"
claims="$(decode "$(echo "${token}" | cut -d. -f2)")"
sub="$(echo "${claims}" | python3 -c 'import sys,json; print(json.load(sys.stdin)["sub"])')"

echo "== The token"
echo "${header}"
echo "${claims}" | python3 -c '
import sys, json
c = json.load(sys.stdin)
# What a certificate is made of; nothing that says who the person is
# beyond the subject, which the certificate will carry anyway.
shown = ["iss", "sub", "aud", "iat", "exp", "repository_id", "namespace", "repository_url",
         "repository_visibility", "sha", "ref", "pipeline_ref", "pipeline_run_url",
         "runner_environment", "trigger"]
print(json.dumps({k: c[k] for k in shown if k in c}, indent=2))'

# A key made for this request and thrown away with it. Fulcio asks for
# proof that the caller holds it: the token's subject, signed with it.
openssl ecparam -name prime256v1 -genkey -noout -out "${work}/key.pem" 2>/dev/null
openssl ec -in "${work}/key.pem" -pubout -out "${work}/pub.pem" 2>/dev/null
printf '%s' "${sub}" | openssl dgst -sha256 -sign "${work}/key.pem" -out "${work}/proof.sig"

python3 - "${work}" "${token}" > "${work}/request.json" << 'PY'
import sys, json, base64
work, token = sys.argv[1], sys.argv[2]
print(json.dumps({
    "credentials": {"oidcIdentityToken": token},
    "publicKeyRequest": {
        "publicKey": {"algorithm": "ECDSA", "content": open(work + "/pub.pem").read()},
        "proofOfPossession": base64.b64encode(open(work + "/proof.sig", "rb").read()).decode(),
    },
}))
PY

echo
echo "== Asking ${FULCIO_URL} for a certificate"
status="$(curl -sS -o "${work}/response.json" -w '%{http_code}' -X POST "${FULCIO_URL}/api/v2/signingCert" \
  -H 'Content-Type: application/json' --data-binary "@${work}/request.json")"
if [ "${status}" != "200" ]; then
  echo "Fulcio answered ${status}:" >&2
  cat "${work}/response.json" >&2
  echo >&2
  exit 1
fi

python3 - "${work}" << 'PY'
import sys, json
work = sys.argv[1]
r = json.load(open(work + "/response.json"))
chain = (r.get("signedCertificateEmbeddedSct") or r.get("signedCertificateDetachedSct") or {}).get("chain", {}).get("certificates", [])
if not chain:
    sys.exit("no certificate in Fulcio's answer")
open(work + "/cert.pem", "w").write(chain[0])
print("a chain of %d certificates" % len(chain))
PY

echo
echo "== The certificate"
openssl x509 -in "${work}/cert.pem" -noout -subject -issuer -dates -ext subjectAltName 2>/dev/null || true

# Fulcio's extensions, by their OID (docs/oid-info.md in sigstore/fulcio).
echo
echo "== What Fulcio made of the claims"
python3 - "${work}/cert.pem" << 'PY'
import base64, re, sys

names = {
    "1.3.6.1.4.1.57264.1.1": "issuer (v1)",
    "1.3.6.1.4.1.57264.1.8": "issuer",
    "1.3.6.1.4.1.57264.1.9": "build signer URI",
    "1.3.6.1.4.1.57264.1.10": "build signer digest",
    "1.3.6.1.4.1.57264.1.11": "runner environment",
    "1.3.6.1.4.1.57264.1.12": "source repository URI",
    "1.3.6.1.4.1.57264.1.13": "source repository digest",
    "1.3.6.1.4.1.57264.1.14": "source repository ref",
    "1.3.6.1.4.1.57264.1.15": "source repository identifier",
    "1.3.6.1.4.1.57264.1.16": "source repository owner URI",
    "1.3.6.1.4.1.57264.1.17": "source repository owner identifier",
    "1.3.6.1.4.1.57264.1.18": "build config URI",
    "1.3.6.1.4.1.57264.1.19": "build config digest",
    "1.3.6.1.4.1.57264.1.20": "build trigger",
    "1.3.6.1.4.1.57264.1.21": "run invocation URI",
    "1.3.6.1.4.1.57264.1.22": "source repository visibility at signing",
    "1.3.6.1.4.1.57264.1.23": "deployment environment",
    "1.3.6.1.4.1.57264.1.24": "token subject",
}


def tlv(der, at):
    """One DER element at an offset: its tag, its value and where the next starts."""
    tag, length, at = der[at], der[at + 1], at + 2
    if length & 0x80:
        n = length & 0x7F
        length, at = int.from_bytes(der[at:at + n], "big"), at + n
    return tag, der[at:at + length], at + length


def children(der):
    at = 0
    while at < len(der):
        tag, value, at = tlv(der, at)
        yield tag, value


def oid(raw):
    arcs, n = [raw[0] // 40, raw[0] % 40], 0
    for byte in raw[1:]:
        n = (n << 7) | (byte & 0x7F)
        if not byte & 0x80:
            arcs.append(n)
            n = 0
    return ".".join(map(str, arcs))


pem = open(sys.argv[1]).read()
der = base64.b64decode("".join(re.findall(r"^[A-Za-z0-9+/=]+$", pem, re.M)))
_, certificate, _ = tlv(der, 0)
_, tbs, _ = tlv(certificate, 0)
found = False
for tag, value in children(tbs):
    if tag != 0xA3:  # [3]: the extensions
        continue
    _, extensions, _ = tlv(value, 0)
    for _, extension in children(extensions):
        parts = list(children(extension))
        ext_oid, content = oid(parts[0][1]), parts[-1][1]
        if not ext_oid.startswith("1.3.6.1.4.1.57264.1."):
            continue
        found = True
        # From .8 on the value is a DER UTF8String; before, the bare text.
        if content[:1] == b"\x0c":
            _, content, _ = tlv(content, 0)
        print("  %-42s %s" % (names.get(ext_oid, ext_oid), content.decode("utf-8", "replace")))
if not found:
    print("  none")
PY

if [ -n "${KEEP_CERT:-}" ]; then
  cp "${work}/cert.pem" "${KEEP_CERT}"
  echo
  echo "certificate kept in ${KEEP_CERT}"
fi

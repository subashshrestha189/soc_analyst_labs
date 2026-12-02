#!/usr/bin/env python3
"""
bola_detector.py — flags BOLA: the same object ID in a URI path accessed
by more than one distinct authenticated subject (JWT 'sub' claim), on
requests that the API actually answered with 2xx.

Usage: python3 bola_detector.py /var/log/nginx/crapi_access.log

Reads the nginx JSON access log (one JSON object per line), decodes each
request's JWT (if present) without verifying its signature — we only need
the claims, and verifying would require the API's signing key, which an
analyst reviewing logs after the fact does not have — and groups 2xx
requests by the object ID embedded in the URL path. Any object ID seen
with more than one distinct subject is flagged.

Two deliberate safeguards against the detector's own trust boundary:
  1. A request's token is only counted when the response status is 2xx.
     nginx logs a request's headers whether or not the backend accepted
     the token, so without this check anyone could send a request with a
     fabricated (and rejected) token and poison the detector into
     flagging a BOLA that never actually succeeded.
  2. A successful request with no parseable Authorization header is not
     silently skipped — it's reported separately as UNAUTHENTICATED
     SUCCESS, since an endpoint leaking data with no token at all is a
     worse bug than BOLA and should not be invisible to this tool.
"""
import sys
import json
import base64
import re
from collections import defaultdict

# Matches a UUID (crAPI's vehicle IDs) or a bare numeric ID segment in a path,
# e.g. /identity/api/v2/vehicle/<uuid>/location
OBJECT_ID_RE = re.compile(
    r"/(?:vehicle|user|videos?|posts?|coupon|orders?)/"
    r"([0-9a-fA-F-]{8,36}|\d+)",
)


def decode_jwt_sub(auth_header: str):
    """Pull the 'sub' (or 'email') claim out of a Bearer JWT. No signature
    check — this is read-only log analysis, not authentication."""
    if not auth_header or not auth_header.startswith("Bearer "):
        return None
    token = auth_header[len("Bearer "):].strip()
    parts = token.split(".")
    if len(parts) != 3:
        return None
    payload = parts[1]
    padded = payload + "=" * (-len(payload) % 4)
    try:
        decoded = base64.urlsafe_b64decode(padded)
        claims = json.loads(decoded)
    except Exception:
        return None
    return claims.get("sub") or claims.get("email")


def main(path):
    # object_id -> list of (time, subject, uri, method)
    seen = defaultdict(list)
    unauth_success = []  # 2xx requests to an object URI with no usable token
    skipped = 0
    rejected = 0  # requests with a token but non-2xx status (not counted)

    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                skipped += 1
                continue

            uri = entry.get("uri", "")
            m = OBJECT_ID_RE.search(uri)
            if not m:
                continue  # this request doesn't touch an identifiable object
            object_id = m.group(1)

            status = entry.get("status", 0)
            is_success = 200 <= int(status) < 300
            subject = decode_jwt_sub(entry.get("auth_header_present", ""))

            if not is_success:
                if subject is not None:
                    rejected += 1  # a forged/invalid token that didn't work — ignore
                continue

            if subject is None:
                # succeeded with no usable token at all — worth its own flag
                unauth_success.append(
                    (entry.get("time", "?"), uri, entry.get("method", "?"))
                )
                continue

            seen[object_id].append(
                (entry.get("time", "?"), subject, uri, entry.get("method", "?"))
            )

    print("=" * 70)
    print("BOLA DETECTION REPORT")
    print("=" * 70)

    flagged = 0
    for object_id, events in seen.items():
        subjects = {s for _, s, _, _ in events}
        if len(subjects) > 1:
            flagged += 1
            print(f"\n[FLAGGED] Object ID: {object_id}")
            print(f"  Accessed by {len(subjects)} distinct identities: {sorted(subjects)}")
            for time_, subject, uri, method in sorted(events):
                print(f"    {time_}  {method:5} sub={subject:30} {uri}")

    if unauth_success:
        print(f"\n[FLAGGED - SEPARATE ISSUE] {len(unauth_success)} successful "
              f"request(s) to an object URI with NO usable token:")
        for time_, uri, method in sorted(unauth_success):
            print(f"    {time_}  {method:5} {uri}")

    print("\n" + "-" * 70)
    print(f"Objects checked: {len(seen)}   Flagged (BOLA indicator): {flagged}")
    if rejected:
        print(f"Ignored {rejected} request(s) with a token that the API rejected "
              f"(non-2xx) — these do not count as access.")
    if skipped:
        print(f"Skipped {skipped} unparsable log line(s).")
    print("Reminder: this flags SUSPECTED BOLA from log evidence. Confirm")
    print("ownership out-of-band (DB lookup, ticket) before treating as")
    print("confirmed — a shared/support account could also explain this.")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: bola_detector.py /path/to/crapi_access.log")
    main(sys.argv[1])

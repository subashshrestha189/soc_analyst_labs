**Objective**

Exploit a Broken Object Level Authorization (BOLA) vulnerability in OWASP crAPI as an attacker, then
switch to the defender and finding same attack in logs and writing a working detection script against it.
BOLA is #1 in the OWASP API Security Top 10, and it’s one of the most common findings in real API pentests.

**Lab Environment**

**Target:** OWASP crAPI (docker-compose stack: identity, community, workshop, mailhog, mongo, postgres),
            hosted on wazuh-docker-manager (Ubuntu Server)
**Reverse proxy:** nginx on the same VM, port 8081, with a custom JSON access log format - this is what made
            the defender side possible
**Attacker/analyst host:** Kali Linux, Firefox + Burp Suite Community
      
**Methodology**

1. Deployed crAPI via docker compose, fixing a LISTEN_IP binding issue that initially left web app reachable
   only from localhost on its own VM, invisible to Kali across the network.
2. Put nginx in front of crAPI logging every request as JSON, so both the attacker and any later analysis
   would be based on the same evidence.
3. Created two accounts (victim and attacker), added a vehicle as victim, and captured the authenticated
   requests in Burp.
4. Exploited the BOLA: means tracked Victim's vehicle location info in Burp Repeater with Attacker's Bearer
   token, keeping Victim's vehicel ID in the URL unchanged. The API then returned Victim's GPS coordinated,
   full name, and email to a request authenticated as Attacker.
5. Verified the finding independently too by decoding both JWTs sub claims from the raw nginx log (not from
   Burp), and confirming victim@gmail.com and attacker@gmail.com both successfully hit the identical
   object ID.
6. Wrote bola_detector.py, a log-analysis script that decodes each request's JWT subject, groups 2xx requests
   by the object ID in the URL, and flags any object ID accessed by more than one distinct subject. Ran it
   against the real log and it correctly flagged the exploit.

**Key Findings**

1. **A reverse-proxy log can prove identity mismatch, if you log the right field.** The nginx config logged
   the full Authorization header (not just whether one was present), which let me decode the JWT sub claim
   straight from access log.
2. **An unsigned JWT read from a log is a claim, not a fact.** Since nginx logs a request's headers 
   regardless of whether the backend accepted the token, anyone can send a request with fabricated token and
   pollute the log with a sub claim that was never actually authenticated. The detector only counts a request
   toward "accessed by this subject" once its response status is confirmed 2xx - otherwise a rejected token
   could trigger a false BOLA flag.
3. **A detector that only looks for a signal can have a blind spot for the signal's absence.** A naive 
   version of this logic would silently skip any request with no parseable Authorization header. If an
   endpoint leaked data to no token at all (worse bug than BOLA), that version would never surface it, so
   the script reports unauthenticated successes as a separate finding instead of dropping them.
4. **Detection is a safety net, not the fix.** Even a correct detector only tells you a BOLA occurred after
   the fact. The real solution is an ownership check in the API's own code (resource.owner_id == request.user.id)
   before returning data - this lab shows the vulnerability but does not patch it (crAPI is intentionally
   left vulnerable for practice).

**Limitations**

1. bola_detector.py reads JWT claims without verifying their signature. This is OK for a log-analysis tool
   (the analyst does not have the signing key), but it means that the tool's output should be treated as a 
   lead to confirm, not a verdict.
2. The object-ID regex is specific to crAPI's URL patterns and would need modification for a different API.
3. This was tested against one exploit sequence on one endpoint (vehicle/{id}/location). It wasn't tested
   against crAPI's other known BOLA-prone endpoints (community posts, workshop orders).

**Skills Demonstrated**

API security testing (Burp Suite). BOLA/IDOR exploitation methodology (OWASP API Security Top 10 #1). 
reverse-proxy logging design. Python log-parsing and detection scripting. Linux VM troubleshooting
(network binding, filesystem corruption recovery, Java/JNA runtime issue)

**Files in this folder**

_incident-report.md:_ the exploit written up as a finding
_detection-rule.md:_ the design behind bola_detector.py
_tools/bola_detector.py:_ the detection script
_screenshots/_

_This is entirely hands-on lab performed against a deliberately vulnerable target (OWASP crAPI). No provided
case study was used._




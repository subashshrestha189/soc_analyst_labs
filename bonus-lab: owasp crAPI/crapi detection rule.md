**Data source**

nginx reverse-proxy access log, in JSON, with full raw Authorization header value logged per request (not just
a boolean presence flag)

**Condition**

For every request whose URL contains an object ID (vehicle, user, video, post, coupon, order):
1. Only count the request if the response status is 2xx.
2. Decode the request's JWT sub/email claim.
3. Group successful requests by object ID.
4. Flag any object ID accessed by more than one distinct subject.
5. Separately flag any successful request to an object-scoped URL with no usable token at all - a different
   finding (unauthenticated access).

**Severity**

1. High: an object ID flagged with 2+ distinct subjects
2. Critical: any object flagged as unauthenticated success (condition 5)
3. Medium: an object ID flagged where the data behind it is low-sensitivity (e.g. a public community post)

**False positives:** Legitimately shared objects - a support/admin account

**Lab support: what's actually been proven vs. what's only reasoned through**

The script has two separate checks. Only one of them has been tested against a real attack and I want to be
clear about which is which rather than suggesting both are equally proven.

1. "Did two different people access the same object?" - this is the main BOLA check and it's been tested for
   real. I ran my actual exploit against crAPI, fed the resulting log into the script, and it correctly
   flagged it. Both victim@gmail.com and attacker@gmail.com successfully accessed the same vehicle ID. To
   support this, I have the script's output and the log.

2. "Did someone access an object with no login token at all?" - is a second, separate safeguard for an even
   worse bug: an endpoint that leaks data to anyone, not just to the wrong logged-in user. Since every request
   I made had a valid token, I never actually tested this. So this part of the script is based on a thorough
   code review, not an actual outcome that I have witnessed.





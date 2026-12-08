---
mpp: patch
---

Fixed a paid request cancelled while the identity client refreshes its proof after a 401 keeping its payment held: the unsent Credential is now rolled back, as when a prover refuses the resend, which releases a Tempo key authorization's reservation.

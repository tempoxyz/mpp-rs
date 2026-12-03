---
mpp: patch
---

Fixed intent checks to be case-sensitive, as mppx's are: a Credential whose Challenge names the intent `Charge` no longer answers a `charge` route, and clients no longer treat it as a charge.

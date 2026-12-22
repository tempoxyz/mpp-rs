---
mpp: patch
---

Fixed the client paying again after a 402 that answers a Payment Credential the caller attached but that can't be read (over the 64 KiB limit or not decodable): the 402 is now returned unpaid, as mppx does. The Tempo charge client also refuses a push payment or Zone withdrawal whose Credential would be too large to send, before moving any funds.

---
mpp: patch
---

Fixed `MppApplicationWsConnect` preserving caller-supplied `Accept-Payment` headers and honoring `Accept-Payment` ranking and `q=0` exclusions when selecting and validating WebSocket payment Challenges.

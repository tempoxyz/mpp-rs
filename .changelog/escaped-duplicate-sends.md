---
mpp: patch
---

Fixed Tempo charge verification missing a node's duplicate-send refusal when a gateway carried it in JSON error data or an HTTP error body after an escape such as a newline: strings the JSON decodes to under message keys such as `message` or `error` are now matched too.

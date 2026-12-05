---
mpp: patch
---

Fixed `HttpTransport::set_credential` sending a Payment credential in `Authorization` when called without a challenge for a challenge that selects `Payment-Authorization`: it now reads the field from the challenge the credential echoes, as mppx does. Attaching a credential, there and on the client's paid retries, also drops a stale Payment credential from `Authorization` and `Payment-Authorization` while keeping other values in either field.

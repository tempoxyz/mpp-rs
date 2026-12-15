---
mpp: minor
---

Fixed Challenge parsing and formatting to reject a padded or standard-alphabet base64 `request` in `WWW-Authenticate`, as mppx does. Clients now refuse servers that send such a `request`.

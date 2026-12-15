---
mpp: minor
---

Tightened `parse_authorization` and `parse_receipt` to reject a tab after the Payment scheme, `=` padding and the standard base64 alphabet, as mppx's `Credential.deserialize` and `Receipt.deserialize` do. Kept accepting those legacy encodings, with a one-time warning, in the server's credential ingestion and in `Receipt::from_response`.

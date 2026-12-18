---
mpp: minor
---

Changed `machine_token::find_route` to return `Result<Option<MachineTokenRoute>, MppError>` and fail when the machine-token balance or the route simulation cannot be read, including when the node rate-limits the read, instead of reporting no route. The Tempo client still pays with its other funding when that read fails, as mppx does.

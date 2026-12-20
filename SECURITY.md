# Security scope

This offline CLI reads untrusted proof bundles from files, directories, or stdin. Keep reads bounded before JSON parsing or post-quantum signature verification. A declared file size is not a substitute for a bounded read; files may change, and stdin has no declared size.

`--require-origin` is required when a relying party needs proof that a published Throndar key signed the bundle. Signature integrity alone can also pass for self-signed bundles, as the README explains. Review any change to the pinned trust anchors separately from routine parser hardening.

Report suspected vulnerabilities privately to the repository owner. Do not include proof contents, customer data, or signing keys in public issues.

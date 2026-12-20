# Security scope

This offline CLI reads untrusted proof bundles from files, directories, or stdin. Keep reads bounded before JSON parsing or post-quantum signature verification. A declared file size is not a substitute for a bounded read; files may change, and stdin has no declared size.

Directory and explicit-path batches also need bounds before verification. The published bundle caps a batch at 64 files and directory enumeration at 4,096 entries; a batch over either limit exits before reading proof contents.

The standalone bundle's present-Falcon co-signature gate is stricter than the current web verifier. A fresh build from the web source did not pass this repository's co-signature regression test, so do not overwrite this distribution without reconciling that policy and rerunning the test. The batch cap is carried as a minimal change to the pinned distribution artifact.

`--require-origin` is required when a relying party needs proof that a published Throndar key signed the bundle. Signature integrity alone can also pass for self-signed bundles, as the README explains. Review any change to the pinned trust anchors separately from routine parser hardening.

Report suspected vulnerabilities privately to the repository owner. Do not include proof contents, customer data, or signing keys in public issues.

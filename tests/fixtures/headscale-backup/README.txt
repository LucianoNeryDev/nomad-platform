Synthetic fixtures are generated in private temporary directories by
tests/headscale_backup_support.py; no fleet data or key material is present.
The NONCRYPTOGRAPHIC-TEST-FIXTURE adapter is defined ONLY in tests, not installed
or selectable by production configuration. Its bytes are NOT age ciphertext.
Synthetic anchor registries do NOT prove authentication or recovery-copy access.
Only the optional real-age integration group tests authenticated encryption,
using freshly generated ephemeral synthetic identities. Missing local binaries
explicitly skip this group; a skip cannot establish recoverability or deployment
readiness. No tests restore, execute Headscale, SSH, or contact a fleet host.

# Local and Private Data

Use `.local/` for private working notes and temporary engineering evidence.
Scanner reports, endpoint data, signing keys, build output, caches, and external
archives are not repository inputs and must not be committed.

Material retained for audit or historical value belongs in a dated directory
outside the checkout. Verify copied file paths, lengths, and SHA-256 hashes
before deleting an original. Never upload endpoint reports or private archives
as public CI artifacts.

# Public keys

`keys/<network>.pub` holds the raw 32-byte Ed25519 public key of that network's signing key
as 64 lower-case hex characters. The signing job verifies every signature against it before
anything is published, and anyone can use it to check a block (see the main README).

A network without a key file is not signed.

`keys/<network>.mldsa87.pub` holds the raw 2592-byte ML-DSA-87 (FIPS 204) public key of that
network's second signing key as 5184 lower-case hex characters: the key bytes inside its
SubjectPublicKeyInfo, without the 22-byte header.

`keys/v2.json` turns the v2 block on or off per network and names the key pair (the SHA-256 of
the raw bytes of both keys) and its `key_generation` (see the main README, "Turning v2 on and off"). A
network enabled there without its key file, or with another key, fails the v2 part of the run;
a key file of a network that is not enabled is not used. A new key pair needs a higher
`key_generation`.

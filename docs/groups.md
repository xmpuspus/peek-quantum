# Group decisions for fresh HTTPS requests

Registry review date 2026-12-30. See [the evidence rules](session.md) and [sources](../policy/groups.json).

A missing or unknown group gives STOP. This table only applies to complete evidence.

| TLS ID | Group | Class | Decision |
|---|---|---|---|
| `6399` | X25519Kyber768Draft00 | retired | BAD |
| `11ec` | X25519MLKEM768 | rfc10024 | GOOD |
| `11eb` | SecP256r1MLKEM768 | rfc10024 | GOOD |
| `11ed` | SecP384r1MLKEM1024 | rfc10024 | GOOD |
| `0200` | MLKEM512 | standalone | BAD |
| `0201` | MLKEM768 | standalone | BAD |
| `0202` | MLKEM1024 | standalone | BAD |
| `11e9` | SecP256r1MLKEM512 | experimental | BAD |
| `11ea` | MLKEM512X25519 | experimental | BAD |
| `11ee` | curveSM2MLKEM768 | experimental | BAD |
| `11ef` | MLKEM1024X448 | experimental | BAD |
| `11f0` | SecP384r1MLKEM768 | experimental | BAD |
| `639a` | SecP256r1Kyber768Draft00 | retired | BAD |
| `001d` | X25519 | classical | BAD |
| `001e` | X448 | classical | BAD |
| `0017` | P-256 | classical | BAD |
| `0018` | P-384 | classical | BAD |
| `0019` | P-521 | classical | BAD |

## TLS aliases

- `prime256v1` means `0017`
- `secp256r1` means `0017`
- `secp384r1` means `0018`
- `secp521r1` means `0019`

## SSH names for reference

These names do not count as HTTPS evidence.

- `mlkem768x25519-sha256`
- `sntrup761x25519-sha512`
- `sntrup761x25519-sha512@openssh.com`

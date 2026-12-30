# 12 — EIP-712 Typed Structured Data

## What is the topic?
EIP-712 is the next step after EIP-191. Instead of signing a plain message, the
user signs **structured data** (a struct) — the wallet displays it in clear
fields, for example "from, to, contents, nonce", so the user knows what they
are signing. This standard is behind ERC-20 permit (EIP-2612), gasless
approvals, and many meta-transactions.

The final digest is created with this formula:
```
keccak256("\x19\x01" || domainSeparator || hashStruct(struct))
```
- `\x19\x01` — the EIP-191 version byte reserved for EIP-712.
- **Domain separator** — the app name, version, `chainId`, and the contract
  address. Because of this, a signature is valid only for that contract and on
  that chain.
- **Struct hash** — the typehash plus every field (dynamic values such as
  string/bytes are hashed first).

## How does the contract work?
`src/EIP712Mail.sol` contains a
`Mail(address from, address to, string contents, uint256 nonce)` struct:

- `domainSeparator()` — builds the separator from the
  `EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)`
  typehash. It is computed fresh every time, so that old signatures become
  invalid after a chain fork.
- `hashMail(Mail)` — the struct hash; the `contents` string is first hashed
  with `keccak256`.
- `getDigest(Mail)` — the final digest with the `"\x19\x01"` prefix.
- `splitSignature` / `recoverSigner` / `verify` — recover the signer from the
  signature and compare it with `mail.from`.
- `executeMail(Mail, bytes)` — anyone (a relayer) can submit a signed mail;
  the authority comes from the signature, not from `msg.sender`.
  `usedNonces[from][nonce]` prevents replay — the same signature cannot be
  used again. The `MailExecuted` event is emitted.

## How to run the tests?
```bash
cd 12-eip712
forge test        # all tests
forge test -vv    # with full detail
```
The tests manually compute the domain separator and struct hash and check that
they match, verify that tampered contents / an incorrect signer / a signature
for another contract fail, and also check the nonce replay revert. No external
library is used.

Deploy script: `script/DeployEIP712Mail.s.sol`
```bash
forge script script/DeployEIP712Mail.s.sol --rpc-url <RPC_URL> --broadcast
```

## Viva / testing questions and answers

**1. What is the difference between EIP-712 and EIP-191?**
EIP-191 signs a plain message (the user often sees only a hash). EIP-712 signs
typed structured data, which the wallet displays in readable fields, and the
domain separator binds the signature to one contract and one chain.

**2. What does the domain separator contain, and why?**
Name, version, chainId, and verifyingContract. Because of this, a signature
made for one app or chain cannot be replayed on another app or chain. The test
`testSignatureInvalidOnOtherContractInstance` proves exactly this.

**3. Why is a string field not included directly in the struct hash?**
It is an EIP-712 rule: dynamic types (`string`, `bytes`, arrays, and nested
structs) are first hashed with `keccak256`, and then that hash is included in
`abi.encode`.

**4. What is `\x19\x01`?**
`\x19` is the EIP-191 prefix byte (so that this cannot become a transaction),
and `\x01` is the EIP-712 version byte.

**5. Why is a nonce included?**
For replay protection. Once a signature has been executed, the nonce is marked
as used; submitting the same signature again reverts with
`EIP712Mail__NonceAlreadyUsed`.

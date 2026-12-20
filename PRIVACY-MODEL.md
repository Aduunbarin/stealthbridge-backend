# Privacy model (backend)

The canonical model, what a private payment hides and what stays public, is in the contracts repository: [PRIVACY-MODEL.md](https://github.com/stealthbridge-labs/stealthbridge-contracts/blob/main/PRIVACY-MODEL.md). This file covers what this service sees.

## Stored

- Signed-in Stellar address, display name and preferences.
- Organisations, memberships, roles, invitations.
- Saved recipients: a label and a Stellar address.
- Business webhook endpoints and hashed API credentials.
- Webhook events not delivered yet: the body (a team or API-credential change, never a payment) encrypted with a key that is not in the database. Deleted on delivery, or 30 days after the event once retries end.
- Single-use nonces that stop replayed requests.

## Never received or stored

Spending or viewing keys, notes, witnesses, proofs, decrypted amounts or recipients of private payments.

## Seen in passing

- Recipient checks see the address being checked.
- Transaction observation sees the hash being looked up.
- The fee relay sees the transaction it pays for, which is public on submission anyway, and the paying account it links to. That linkage is why the relay refuses a customer wallet as the sender of an in-pool transfer or withdrawal.
- Server logs and the hosting provider see request metadata (IP, timing).

The planned event indexer will store only public pool events. It cannot decrypt notes.

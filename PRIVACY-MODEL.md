# Privacy model (backend)

The canonical model, what a private payment hides and what stays public, is in the contracts repository: [PRIVACY-MODEL.md](https://github.com/stealthbridge-labs/stealthbridge-contracts/blob/main/PRIVACY-MODEL.md). This file covers what this service sees.

## Stored

- Signed-in Stellar address, display name and preferences.
- Organisations, memberships, roles, invitations.
- Saved recipients: a label and a Stellar address.
- Business webhook endpoints and hashed API credentials.
- Webhook events not delivered yet: the body (a team or API-credential change, never a payment) encrypted with a key that is not in the database. Deleted on delivery, or 30 days after the event once retries end.
- Single-use nonces that stop replayed requests.
- Signed-in sessions: see the passkey table below.

## Never received or stored

Spending or viewing keys, notes, witnesses, proofs, decrypted amounts or recipients of private payments.

## Seen in passing

- Recipient checks see the address being checked.
- Transaction observation sees the hash being looked up.
- The fee relay sees the transaction it pays for, which is public on submission anyway, and the paying account it links to. That linkage is why the relay refuses a customer wallet as the sender of an in-pool transfer or withdrawal.
- Server logs and the hosting provider see request metadata (IP, timing).

## Passkey onboarding and sponsorship

What this service and the relay see when someone creates a passkey account, replaces its passkey or adds funds with it. The passkey's private key, its PRF output, the authenticator's attestation and the name shown in the password manager stay in the browser and are never sent here.

| Data | Where it is seen | Why | Kept |
| --- | --- | --- | --- |
| Wallet address signed in with (the account's recovery wallet) | Every signed request from the app | To know which account is asking, and to require that this wallet authorised the deployment | Sessions: until a day after the session ends. Relay rows: never, only the hash below |
| Session id, and a label such as "Chrome on Linux" | Sign-in | The sessions list in Settings and "sign out everywhere". The label is all that is kept of the browser's user agent | Until a day after the session ends |
| Credential id and public key of the passkey, recovery wallet, daily limits | Inside the deployment the relay pays for | To check that it is exactly the pinned account profile | Not stored or logged here. They are constructor arguments, so they are public on Stellar from then on |
| Account address, pool, asset and amount of a deposit | Inside the deposit the relay pays for | To check that it is exactly a deposit into a locked pool | Not stored or logged here. Deposits are public on Stellar |
| Transaction hash and fee of each sponsored transaction | The relay | Hourly limits and the daily budget | Two days (removed when the relay is next used) |
| HMAC of the wallet address, of the IP address when the app passes it on, and of the request's nonce, under a server secret and the date | The relay | Hourly limits without storing the address or IP | Two days, beside the transaction hash |
| Request nonce, with no account beside it | The relay | Stops a request being used twice | One hour (removed when the relay is next used) |
| Kind of request (deployment or deposit) and outcome | Logs | Operations | As long as the host keeps logs |
| Error code, fixed message, page, app version, browser family, HMAC of the IP address | Error reports from the app | To find faults | 30 days |

Replacing a passkey does not go through the relay: the recovery wallet submits it and pays. Restoring an account on a new device reads Stellar directly from the browser.

**What we can still link.** The relay handles sponsorship and hidden-sender payments for a signed-in session, so while it runs we could tell which wallet submitted which transaction, and the secret would let us recompute the hashes above for two days. [#63](https://github.com/stealthbridge-labs/stealthbridge-backend/issues/63) replaces the session with tokens that can't be linked to it; until it ships, sponsorship is not unlinkable from us. The public can link a passkey account to its recovery wallet in any case: both are in the deployment on Stellar.

The planned event indexer will store only public pool events. It cannot decrypt notes.

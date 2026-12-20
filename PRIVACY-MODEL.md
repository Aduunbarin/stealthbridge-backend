# Privacy model (backend)

The canonical model, what a private payment hides and what stays public, is in the contracts repository: [PRIVACY-MODEL.md](https://github.com/stealthbridge-labs/stealthbridge-contracts/blob/main/PRIVACY-MODEL.md). This file covers what this service sees.

## Stored

- Signed-in Stellar address, display name and preferences.
- Organisations, memberships, roles, invitations.
- Saved recipients: a label and a Stellar address.
- Business webhook endpoints and hashed API credentials.
- **Payout requests of a business: recipient, amount, reference, who asked and who approved, and the transaction hash.** This is the one place where we can read who a private payment goes to and how much it is. A colleague has to see it to approve it. The ledger and everyone outside the organisation still can't.
- Payment records of fintechs: an id, the asset, their reference, the status and the public transaction hash. No recipient and no amount.
- Cash-in and cash-out at an anchor: the account, the anchor's domain, its transaction id and a coarse status reported by the app. No amount, identity, bank detail or anchor login token. The anchor itself knows its customer.
- Operator reviews of organisations: reviewer, decision, reason.
- Webhook events not delivered yet: the body (a team, API-credential or status change; never a recipient or amount) encrypted with a key that is not in the database. Deleted on delivery, or 30 days after the event once retries end.
- Single-use nonces that stop replayed requests.
- Signed-in sessions: see the passkey table below.

## Never received or stored

Spending or viewing keys, notes, witnesses and proofs. Recipients or amounts of private payments, except in a business payout request (above).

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

## Relay access without a session

The relay takes an anonymous token instead of the signed-in session, so that we can't tell who submitted a transaction. Tokens are blind signatures (RFC 9474): the device has random values signed without showing them to us, and later spends one per payment.

| When | What this service sees | What it keeps |
| --- | --- | --- |
| A signed-in device asks for tokens | The wallet address, and blinded values that say nothing about the tokens | How many tokens an HMAC of the address, and one of the IP address, got that day. Deleted the next day |
| A token is spent | The token and the transaction, with no session, cookie or address | A hash of the token, so that it works once, with no time beside it. Deleted with its key after at most two weeks |

**What we can still see or guess.** The transaction itself, which is public on submission anyway. The time and IP address of each request, at the hosting platform: the same IP address asking for tokens and spending one right after is a strong hint, which is why tokens are fetched ahead of time. The crowd is everyone who was issued tokens with the same weekly key: with few users it is small.

**During the changeover** the relay still accepts a signed-in session from app versions that don't send tokens. For those, we could tell which wallet submitted which transaction while it runs, and for two days from the hashes above.

The public can link a passkey account to its recovery wallet in any case: both are in the deployment on Stellar.

The planned event indexer will store only public pool events. It cannot decrypt notes.

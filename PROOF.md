# Validation Accuracy

## What the tool can prove

- An address matches syntax rules.
- A domain exists and publishes MX records.
- A domain is in the built-in or configured disposable-domain list.
- A local part is a recognizable role account.
- A common provider or free-provider domain is detected.
- A domain appears to contain a common typo.
- CSV and TXT batches are complete and exportable.

## What the tool cannot prove

It cannot prove that a mailbox exists, that it is active, that the user controls
it, or that it belongs to a named person. DNS and syntax results can change.

Never interpret `Likely deliverable` as guaranteed delivery or mailbox
ownership.

## Recommended opt-in verification

1. Present the address owner's purpose and consent.
2. Send a short-lived verification code or link.
3. Require the recipient to open or enter that value.
4. Store only `pending`, `verified`, or `expired`.
5. Record consent, timestamp, and deletion deadline.
6. Delete verification data when it is no longer required.

No SMTP account guessing or recipient enumeration is included.

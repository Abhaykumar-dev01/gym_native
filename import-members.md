# Importing an existing member list

A gym that already has members (a register, an Excel sheet) does not need to
re-type them one by one. This import registers each member through the same
`register-member` function the dashboard uses, so every imported member gets
a real login, a membership, an invoice and a first-login OTP.

The demo seed is untouched — this only **adds** members.

## How to use it

1. Copy the template and fill it in:

   ```bash
   cp members-template.csv members.csv
   ```

   Edit `members.csv` with the gym's real members. Columns:

   | Column | Required | Notes |
   |---|---|---|
   | `full_name` | yes | |
   | `phone` | yes | 10-digit mobile. `+91` / leading `0` are stripped. |
   | `email` | no | If blank, the script uses `<phone>@import.local` as a placeholder and flags it. Collect the real email later. |
   | `date_of_birth` | no | `YYYY-MM-DD`. Needed for forgot-password (phone + DOB). |
   | `plan_name` | yes | Must match a plan name in the database, e.g. `Annual Pro`. |
   | `start_date` | no | `YYYY-MM-DD`. Blank = membership starts today. |
   | `expiry_date` | no | `YYYY-MM-DD`. Blank = fresh term (today + plan length). |
   | `payment_mode` | no | `UPI` or `Cash`. Default `UPI`. |

2. Check it first (creates nothing):

   ```bash
   node import-members.mjs --file members.csv --dry-run
   ```

3. Run it (from the repo root, where `.env` is):

   ```bash
   node import-members.mjs --file members.csv
   ```

   Needs Node 18+. It signs in as the owner (`OWNER_EMAIL` / `OWNER_PASSWORD`
   from `.env`, defaulting to `owner@gym.com` / `SEED_OWNER_PASSWORD`) and uses
   the anon + service keys from `.env`.

## What you get

- **`import-results-<timestamp>.csv`** — one row per member: name, phone,
  email, member code, **OTP**, status, note. This is the hand-out list.
  Hand each member their OTP **in person**. On first sign-in they must set
  their own password. The OTPs do not expire in 7 days, but never share them
  in a group chat.
- A summary: how many imported, duplicate, failed, skipped.

## What the script does per member

1. Calls `register-member` (fresh term from today) with a 6-digit OTP it
   generates. The WhatsApp message the function builds is **not sent** —
   the owner hands the OTP out in person instead.
2. If `start_date` / `expiry_date` are given, it corrects the membership
   dates to the real ones from the owner's register (via the data API with
   the service key). Dates are read as IST calendar days.
3. If a phone or email already exists, the row is reported as a **duplicate**
   and skipped. Re-running the script is safe.

## Honest limits

- The invoice created is for the plan's **current** price (18% GST math) —
  a record of the membership, not of the payment the member made in the past.
- Members imported without a real email get the `<phone>@import.local`
  placeholder. They can still sign in with it + their OTP, but collect the
  real email and update it.
- If a row fails (unknown plan, bad date, server error), the script logs it
  and keeps going. Fix those rows in the CSV and re-run — the good rows
  will just show up as duplicates.

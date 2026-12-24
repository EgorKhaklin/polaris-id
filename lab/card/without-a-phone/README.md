# A person with a card and no phone, at a counter with no connection

**Reader:** anyone who wants to see an ID checked where the person has no smartphone and the counter has no
internet. **Job:** one command to run on your own machine, what it shows, and what it prints.

An office issues test IDs and puts each on a card that opens with a PIN. The reader at a counter is updated
while it has a connection, and then the connection is cut. A person puts the card on the reader, types
the PIN, and hands over a slip of paper with the number of the ID.

| At the counter | Answer |
|---|---|
| the card, with its PIN and its number | accepted |
| the same card, with a wrong PIN | refused: wrong PIN |
| a copy of the card, made without its key | refused: a copy |
| a card of an office this reader does not know | refused: unknown office |
| a homemade card that names the office | refused: forged |
| a card whose ID was ended before the reader's last update | refused: ended |
| the same card, with the number of an ID that still stands | refused: another ID's number |
| a card whose ID was ended after the reader's last update | accepted, as of the day of that update |
| that card, after the reader's next update | refused: ended |
| the first card, on a reader not updated for two days | refused: the reader needs an update |

The office, the cards and the people are played by [walk.py](walk.py), and the IDs are test entries. The cards
are emulated: each is a program, [`polaris_card/emulator.py`](../../../polaris_card/emulator.py), that takes the
commands of the [card profile](../../../docs/design/card-profile.md) and gives its answers. The signatures are
real, ML-DSA-65 and P-256, made with keys that exist only during the run.

## What you need

- macOS, or a Linux that lets an ordinary user run `unshare --map-root-user --net true`.
- `python3` (3.10 or later) with the package `cryptography`, 50 or later.
- A copy of this repository. Run the command from its top folder.

It uses no internet connection, no Docker and no database, and leaves nothing behind.

## Run it

```bash
python3 lab/card/without-a-phone/walk.py
```

It takes a few seconds.

## What it prints

Numbers, dates and times will differ.

```text
A card, no phone, no connection

1. Harbor Identity Office issues three test IDs
   Each ID is on a card of its own, signed with ML-DSA-65 and with P-256, and opens with a PIN.
   The cards are emulated: each is a program that answers as the card profile says.
   Each person also gets the number of the ID on a slip of paper, such as TKN-TEST-DF5345420098.
   Nobody has a phone. One of the three IDs is ended before the reader is updated.

2. The reader at the counter is updated while it has a connection
   It keeps the office's public keys and the office's signed list of ended IDs.
   The list is from 2026-12-24 03:58:43 UTC, good until 2026-12-25 03:58:43 UTC, and has 1 entry.

3. The connection is cut
   The reader now runs in a process without a network.
   It asked the office for a newer list: [Errno 1] Operation not permitted.
   The office was there: the same question from outside that process got an answer.

4. At the counter: a card on the reader, a PIN typed in, the number from the slip

   answer    what is put on the reader, and the reason
   --------  ------------------------------------------------------------
   ACCEPTED  the card, with its PIN and its number
             signed by the office, and not on its list of ended IDs of 2026-12-24 03:58:43 UTC; the
             reader knows of nothing later.
   REFUSED   the same card, with a wrong PIN
             wrong PIN: the card did not open.
   REFUSED   a copy of the card, made without its key
             a copy: the card does not hold the key that the office signed for.
   REFUSED   a card of an office this reader does not know
             unknown office: the card is from office number 2, and this reader was given the keys of
             number 1.
   REFUSED   a homemade card that names the office
             forged: the card names the office, and the office did not sign it.
   REFUSED   a card whose ID was ended before the reader's last update
             ended: this ID is on the office's list of ended IDs of 2026-12-24 03:58:43 UTC.
   REFUSED   the same card, with the number of an ID that still stands
             another ID's number: the number on the slip is not the number of the ID on this card.
   ACCEPTED  a card whose ID was ended after the reader's last update
             signed by the office, and not on its list of ended IDs of 2026-12-24 03:58:43 UTC; the
             reader knows of nothing later.

5. The next update, and the connection is cut again

   answer    what is put on the reader, and the reason
   --------  ------------------------------------------------------------
   REFUSED   the card whose ID was ended in between
             ended: this ID is on the office's list of ended IDs of 2026-12-24 03:58:45 UTC.
   REFUSED   the first card, on a reader not updated for two days (its clock is set ahead)
             the reader needs an update: its list of ended IDs is from 2026-12-24 03:58:45 UTC and
             was good until 2026-12-25 03:58:45 UTC. Connect it and update it.

10 of 10 answers are the expected ones.
```

The command exits 0 when every answer is the expected one, 3 when one is not, 1 when a step failed, and 2 when
something it needs is missing.

## How the connection is cut

The reader is a process of its own, [reader.py](reader.py), started without a network: with `sandbox-exec` on
macOS and `unshare` on Linux. Before it takes a card it asks the office for the newest list, at the address its
last update came from, and it stops if it gets an answer or finds a route out. Right after that, the walk asks
the same question from outside, and stops if it gets none. So the office was there, and the reader could not ask
it.

A card reaches the reader as command bytes and answer bytes over a pipe. The reader never holds a card's key.

## How the reader knows that an ID still stands

At setup the reader gets the office's two public keys. At every update it gets the office's signed list of ended
IDs, `polaris-revocation-feed/1` in the [wire specification](../../../docs/reference/WIRE-SPEC.md). It is one
list for all the office's IDs, the same for every reader, and good for one day, so it fits a reader that is
updated every night.

The list goes by the number of the ID, and the card carries a fingerprint of that number. The slip of paper
joins the two: the reader checks that the number on it belongs to this card, and then looks for it in the list.
Every answer that rests on the list says when the list was made. An ID that is ended after that is refused from
the next update on.

With the number, the reader has learned a stable credential identifier. [The verifier
device](../../../docs/design/verifier-device.md) calls that `credential-linkable`.

## The files here

- [walk.py](walk.py): the one command. It plays the office, the cards and the people.
- [reader.py](reader.py): the reader, its update, and its answers. The signatures and the list are decided by
  [`card_profile.py`](../../../polaris_card/card_profile.py),
  [`verifier_device.py`](../../../polaris_card/verifier_device.py) and `polaris-verify`.
- [test_without_a_phone.py](test_without_a_phone.py): runs the walk, and runs it again with each refusal taken
  out, which has to turn that refusal's row red.

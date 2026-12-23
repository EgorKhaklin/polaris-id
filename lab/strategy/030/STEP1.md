# 030 step 1: a photo asked for separately, and drawn under a rule

Measured 2026-12-23 for step 1 of [030-holder-photo.md](../030-holder-photo.md), in process, with `polaris-oid4vp`
1.5.0 from this tree, Python 3.12.16, `cryptography` 50.0.2 and libjpeg-turbo 3.2.1. No product file was changed. The
wallet is the test's own; no wallet app has run this.

| File | What it is |
|---|---|
| [`ask.py`](ask.py) | The two requests: the facts, then the same facts with the picture |
| [`draw.py`](draw.py) | The drawing rule: a new JPEG from the parts an image needs |
| [`test_030.py`](test_030.py) | 58 tests, and the 120 removals that must turn them red |

```
python -m unittest lab/strategy/030/test_030.py
python -B lab/strategy/030/test_030.py --mutants
```

**Result.** 58 of 58 tests pass, and 120 of 120 removals turn the named test red by a failed assertion. The suite makes
the removals itself, in a copy, as its last test. One test turns pictures with macOS's `sips` and is skipped elsewhere.

## The two requests

One credential is issued once under a test key, with an age and a picture that are signed and hidden separately. Every
row was run for an SD-JWT VC and for an mdoc, with the same outcome.

| Second request | Result |
|---|---|
| not made yet | the age |
| open | the age, "picture asked for" |
| shown | the age and the picture, both from this answer |
| declined, encrypted or in the clear | the age, "no picture given" |
| answered with the picture left out, or with the picture and not the age | the age, "no picture given" |
| refused, and then answered with the picture | the age and the picture |
| ended by the checker, or by its 300-second lifetime | the age, "no picture given"; an answer that comes later gets 400 and changes nothing |
| the document has no picture | the age, "no picture given" |
| the picture is empty or null | the age, "no picture given" |
| answered by a minor with a copy of their own, after the owner answered the first | "over 18" is false, beside the minor's picture; declining a third request does not bring the owner's age back |
| answered with a credential whose holder's key the sender does not have | 400; still "picture asked for", and the holder's own answer is then accepted |
| answered with a picture too large for the verifier | 400; "picture asked for", then "no picture given" once the request ends |
| made again after a picture was shown | the age, "picture asked for"; the picture is gone, and an answer to the request before it gets 400 |

- **An mdoc takes two verifier objects.** `new_request(claims=...)` refuses an mdoc, so the first verifier is built for
  the age and the second for the age and the portrait. Nothing in the package had to change.
- **With everything asked in one request**, the holder who keeps the picture back gets no result at all, in both formats.
- **The words are the same; the moment is not.** A refusal is known when it arrives. Silence is known when the request
  ends.
- **The cause stays inside `ask.py`.** The verifier's verdict names it, so `receive` returns only the status and the
  body the wallet is answered with. The status still differs: 200 for an error the wallet sent, and 400 for a picture
  left out.
- **Anyone who saw the request can send a refusal.** The page then says "no picture given", and the holder's own answer
  still counts until the request ends.
- **A fact is asked for without the `values` it must have.** With them the verifier refuses a minor's own copy, picture
  and all, and the owner's fact would stand. `ask.py` refuses such a fact, so a false value shown with a picture
  replaces the first. A minor who shows no picture has declined it, and the first answer stands.
- **The verifiers are built with `redirect=False`.** Otherwise each keeps an accepted answer, picture included, for a
  code nobody here redeems. `ask.py` refuses one built the other way.

## The drawing rule

| Picture | Drawn? |
|---|---|
| a mark in a comment, before the frame, after the frame, after the end | drawn; the mark is gone and the pixels are the same |
| JFIF and EXIF segments | drawn, without them |
| an Exif orientation of 1 to 8, in both byte orders | drawn, and stands as the one received does, by macOS's `sips` |
| a mark in every other place of that Exif segment | drawn; the mark is gone. For an orientation of 2 to 8 the new file has an Exif segment of 36 bytes, the same each time but for that number |
| an orientation that cannot be read, or that comes after the frame | drawn, without one |
| three components with an Adobe segment that says anything but YCbCr, alone or beside one that says YCbCr | not drawn |
| components with numbers other than 1, or 1, 2 and 3; the letters R, G and B, with any segment or none | not drawn |
| a table no scan uses, or one defined again before its scan | drawn, without it |
| a text spread over 22 restart-interval segments; an interval no scan reaches | drawn, without them |
| a web address on a local server that would have served a JPEG | not drawn; no socket opened, no name looked up, no request at the server |
| an SVG, a number, a list, text that is not base64 | not drawn |
| a progressive frame, and seven other markers a baseline file does not have | not drawn |
| a side of 4,097 or of 0 pixels; 60,000 x 60,000; one byte over 512 KiB | not drawn; 4,096 x 4,096 and exactly 512 KiB are |
| a file cut to any length, from 2 bytes to one byte short | not drawn |
| a table, a frame or a scan's head with bytes to spare; a second frame; a scan before its frame | not drawn |
| a component scanned twice, never, or not in the frame | not drawn |
| 12 bits a sample; four components; a component named twice | not drawn |
| a sampling factor outside 1 to 4, or one that does not divide the largest in its direction | not drawn |
| a scan of several components with more than ten blocks in a unit | not drawn |
| a Huffman table with a symbol that baseline does not have, or with one symbol twice, used or not | not drawn |
| a Huffman table with more codes than their lengths allow, or with the code of all ones | not drawn |
| a scan that needs a quantization table with other steps than an earlier scan used under its number | not drawn |
| a scan with a restart marker missing, added or out of order, by its interval | not drawn |
| a scan with a block too few or too many, a code its tables do not have, or anything after its last block | not drawn |
| a scan that names a table the file does not hold | not drawn |
| a block out of the range of eight-bit samples; a file that `djpeg` and macOS show as two different faces | not drawn |

**Why every scan is read.** A file can be valid in each part and still show one face in `djpeg` and another in macOS's
`sips`, when its values run out of range. Whoever hands an issuer such a file can have one face signed and another
shown. The rule reads each scan and refuses a block whose values, times their steps and less half a step each, have
squares that sum to more than 1,024 squared. The transform of ITU-T T.81 (A.3) makes no such block from samples of
eight bits. The suite builds a file of two faces, and it is drawn again when that line is removed.

**What reading costs**, in processor time on a busy M2: about 0.05 seconds for the reference issuer's picture of 18,861
bytes, 0.9 for a picture of 384,372 bytes, and 2.8 for the slowest file found within 512 KiB. A blank gray frame of
4,096 x 4,096 is 65,676 bytes and takes 0.5.

**Why components 1, 2 and 3.** The segments that name the colors stay behind, so the numbers alone have to say them.
`djpeg` and macOS's `sips` both read 1, 2 and 3 as YCbCr. They differ on components R, G and B: RGB to the first, and
YCbCr to the second.

The connection test listens to Python's own audit events, and first sees a real request to the same server.

**Pictures made elsewhere.** `python -B lab/strategy/030/test_030.py --outside FILE` puts a file through the rule and
through both requests in both formats, and compares pixels with `djpeg`.

| File | Result |
|---|---|
| the reference issuer's test picture, [v0.11.1](https://raw.githubusercontent.com/eu-digital-identity-wallet/eudi-srv-pid-issuer/v0.11.1/src/main/resources/eu/europa/ec/eudi/pidissuer/adapter/out/pid/Portrait.jpg), 18,861 bytes, SHA-256 `e806ade4e88661e4ac6ed5353f930aa3ebb6c70228897c00b56192df2fd2d6f8` | drawn in both formats, 461 bytes left behind, same pixels |
| the test's picture encoded again by `cjpeg`: default, `-sample 1x1`, `-sample 2x1`, `-grayscale`, `-restart 1`, `-optimize`, and one scan for each component | seven drawn, same pixels |
| the same by `cjpeg -rgb`, `-progressive` and `-arithmetic` | not drawn |

Through the rule alone:

| Files | Result |
|---|---|
| 60 by cameras and phones of 36 makes, from [metadata-extractor-images at 4d16baa](https://github.com/drewnoakes/metadata-extractor-images/tree/4d16baa6cd26d20be0df1a8617550df566c39bd1/jpg), with the two size limits lifted | 60 drawn, same pixels by `djpeg`; 5 are within 512 KiB as they are |
| 300 of black and white alone, by `cjpeg -dct int` and `-dct float` at quality 75 to 100 | 300 drawn |
| 150 of the same by `cjpeg -dct fast`, an approximation whose values can pass the range above | 116 drawn |
| 150 faces of plain shapes by `cjpeg -dct fast`; 150 more with 20 times the contrast | 150 drawn; 138 drawn |

The test's own decoder and `djpeg -grayscale -dct float` gave the same luma for every pixel of the test's picture.

The rule checks the structure named above. It copies the tables a scan uses and the scan itself, which has to hold the
frame's blocks and nothing else.

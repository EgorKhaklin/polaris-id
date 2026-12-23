# 030 step 1: a photo asked for separately, and drawn under a rule

Measured 2026-12-23 for step 1 of [030-holder-photo.md](../030-holder-photo.md), in process, with `polaris-oid4vp`
1.5.0 from this tree, Python 3.12.16, `cryptography` 50.0.2 and libjpeg-turbo 3.2.1. No product file was changed. The
wallet is the test's own; no wallet app has run this.

| File | What it is |
|---|---|
| [`ask.py`](ask.py) | The two requests: the facts, then the same facts with the picture |
| [`draw.py`](draw.py) | The drawing rule: a PNG of the pixels computed from the JPEG |
| [`test_030.py`](test_030.py) | 64 tests, and the 130 removals that must turn them red |

```
python -m unittest lab/strategy/030/test_030.py
python -B lab/strategy/030/test_030.py --mutants
```

**Result.** 64 of 64 tests pass, and 130 of 130 removals turn the named test red by a failed assertion. The suite makes
the removals itself, in a copy, as its last test. Two tests need macOS's `sips` and one needs `djpeg`; each is skipped
where its tool is missing, and no removal rests on them.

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

The rule reads the JPEG to its pixels and writes a PNG of them. The PNG is a signature and three chunks: size, pixels
and end. A refusal has one of three reasons. **Standard**: ITU-T T.81 does not have it in a baseline file.
**Decoders**: they show it in different ways, or some do not show it. **Bounds**: what this rule reads, and how much of
it.

| Picture | Drawn? |
|---|---|
| gray, or color in any sampling the rule reads; one scan or several; with restarts or without; a size that ends inside a unit | drawn |
| a mark in a comment, before the frame, after the frame, after the end | drawn; the mark is gone and the pixels are the same |
| a mark as the steps of the table in use, as the symbols of a table no scan uses, spread over restart-interval segments, or as the data of a scan | drawn; the mark is nowhere in the PNG, packed or unpacked |
| JFIF and EXIF segments | drawn, without them |
| an Exif orientation of 1 to 8, in both byte orders | drawn, and turned as macOS's `sips` turns the one received |
| a mark in every other place of that Exif segment | drawn; the mark is gone |
| an orientation that cannot be read, or that comes after the frame | drawn as it is stored |
| a table defined again before the first scan; a Huffman table changed between scans; a quantization table defined again with the same steps | drawn; a scan has the tables in force when it began (B.2.4) |

| Picture | Not drawn, because of |
|---|---|
| an APP2 segment anywhere before the end marker, whatever it holds | decoders: color profiles and the index of further pictures stand there. `djpeg` shows the suite's file as a round face; Chrome 159, headless, goes by its profile and shows a square one, with a profile of curves and with one of a table. Of the 60 camera files below, 9 are refused for this segment: 3 hold a color profile, 3 `MPF`, 3 `FPXR`, and none anything else. A camera file is not an issued picture, and the reference issuer's picture has no such segment |
| three components with an Adobe segment that says anything but YCbCr, alone or beside one that says YCbCr | decoders |
| components with numbers other than 1, or 1, 2 and 3; the letters R, G and B, with any segment or none | decoders |
| a component scanned twice | decoders |
| a quantization table after a scan that is new or has other steps than before | decoders: `djpeg` reads a scan with the steps before it; `sips` keeps to the steps before the first scan, and shows nothing when a component has none there |
| the components of one scan in another order than the frame's | standard, B.2.3; decoders |
| a component that is not in the frame, or never scanned | standard, B.2.3 and B.2.1 |
| a scan with a restart marker missing, added or out of order, by its interval | standard, B.2.1; decoders |
| a scan with a block too few or too many, a code its tables do not have, a table the file does not hold, or anything after its last block | standard, F.1.2; decoders |
| a sample more than 256 from the middle; two files that decoders show as two different pictures | decoders |
| a sampling factor that does not divide the largest in its direction | decoders: `djpeg` reads no others |
| a sampling factor outside 1 to 4; 12 bits a sample; a component named twice | standard, B.2.2 |
| a scan of several components with more than ten blocks in a unit | standard, B.2.3 |
| a quantization table with a step of 0, used or not | standard, B.2.4.1 |
| a Huffman table with a symbol that baseline does not have, used or not | standard, F.1.2 |
| a Huffman table with more codes than their lengths allow, or with the code of all ones | standard, annex C |
| a table, a frame or a scan's head with bytes to spare; a second frame; a scan before its frame | standard, B.2 |
| a file cut to any length, from 2 bytes to one byte short | standard, B.2.1 |
| a progressive frame, and seven other markers; four components | bounds |
| 801 x 800 pixels in color, 1,385 x 1,385 in gray; 65,535 x 1 with a sampling of 4 x 4; 60,000 x 60,000; one byte over 512 KiB | bounds; 800 x 800 and exactly 512 KiB pass |
| a side of 0 pixels | bounds |
| a web address on a local server that would have served a JPEG | bounds; no socket opened, no name looked up, no request at the server |
| an SVG, a number, a list, text that is not base64 | bounds |

**How a pixel is computed.** The transform of T.81 (A.3.3) runs in floating point, and each sample is rounded and held
to eight bits. A sample of a color stands for all the pixels it covers. YCbCr becomes RGB as JFIF has it. Two other
decoders read the same files: the suite's own, which is separate code, and `djpeg -dct float -nosmooth` of
libjpeg-turbo 3.2.1. The largest difference in a value of a pixel was 1 from the first, over 1,000 random files, and
2 from the second, over the same files and 900 faces by `cjpeg`. macOS's `sips` reads the PNG back to exactly the
pixels written.

**What the bound on samples is for.** The values of a JPEG can stand for a sample far outside eight bits. From about 512
beyond the middle, some decoders hold it to white and others wrap it round to black. Whoever hands an issuer such a file
can have one face signed and another shown. The suite builds two. `djpeg` and macOS's `sips` show the first as two
faces. `djpeg` shows the second as a dark face on a bright ground, and `djpeg -dct float` shows its negative. Both are
drawn again when the bound is removed. The bound does not make all views of a file received alike: `sips` of macOS
27.2.1 smooths small pictures, for one, and moves them by some tones.

| Files | The farthest sample from the middle | Refused by a bound of 256 |
|---|---|---|
| 60 by cameras and phones, named below | 170 | 0 |
| 5,100 faces of plain shapes by `cjpeg`, quality 1 to 100 | 225 | 0 |
| 900 of the same with 3 times the contrast | 211 from quality 30 up, 308 below | 0 from quality 30 up, 6 of 360 below |
| 900 with 20 times the contrast | 244 from quality 30 up, 312 below | 0 from quality 30 up, 24 of 360 below |
| 900 of black and white squares | 211 | 0 |
| 900 of black and white noise | 203 from quality 50 up, 267 from 30 to 49, 407 below | 0, 2 of 180, 209 of 360 |
| 900 of colored noise, each value 0 or 255 | 217 from quality 50 up, 269 from 30 to 49, 390 below | 0, 10 of 180, 284 of 360 |
| 900 of one wave of the transform | 201 | 0 |

The first row is measured on all 60 files, with the size limits and the rule on APP2 off. A third of each row by `cjpeg`
is by each of `-dct int`, `-dct fast` and `-dct float`.

**What it costs**, in processor time on an M2 that was busy: 0.7 seconds for the reference issuer's picture of 626
x 626 pixels, and 3.0 for the slowest file found within the two limits. The limit on size counts the samples to
write, with those that fill the last units. In color the largest square is 800 x 800 pixels, and in gray 1,384 x 1,384.
[NIST SP 800-76-2](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-76-2.pdf), section 7, asks for a
face image more than 420 pixels wide, in a format it calls functionally identical to that of ISO/IEC 19794-5. Pictures
of 420 x 525 and 480 x 640 pixels take 0.7 and 0.9 seconds.

**Why components 1, 2 and 3.** `djpeg` and macOS's `sips` both read them as YCbCr when no Adobe segment says otherwise.
They differ on components R, G and B: RGB to the first, and YCbCr to the second.

The connection test listens to Python's own audit events, and first sees a real request to the same server.

**Pictures made elsewhere.** `python -B lab/strategy/030/test_030.py --outside FILE` puts a file through the rule and
through both requests in both formats, and compares pixels with `djpeg -dct float -nosmooth`.

| File | Result |
|---|---|
| the reference issuer's test picture, [v0.11.1](https://raw.githubusercontent.com/eu-digital-identity-wallet/eudi-srv-pid-issuer/v0.11.1/src/main/resources/eu/europa/ec/eudi/pidissuer/adapter/out/pid/Portrait.jpg), 18,861 bytes, SHA-256 `e806ade4e88661e4ac6ed5353f930aa3ebb6c70228897c00b56192df2fd2d6f8` | drawn in both formats, same pixels |
| the test's picture encoded again by `cjpeg`: default, `-sample 1x1`, `-sample 2x1`, `-grayscale`, `-restart 1`, `-optimize`, and one scan for each component | seven drawn, same pixels |
| the same by `cjpeg -rgb`, `-progressive` and `-arithmetic` | not drawn |

Through the rule alone:

| Files | Result |
|---|---|
| 60 by cameras and phones of 36 makes, from [metadata-extractor-images at 4d16baa](https://github.com/drewnoakes/metadata-extractor-images/tree/4d16baa6cd26d20be0df1a8617550df566c39bd1/jpg), with the two size limits lifted and none turned | 51 drawn, largest difference 2; 9 not drawn, for an APP2 segment. With that rule off all 60 are drawn, largest difference 2. 5 are within 512 KiB as they are |
| 3,000 by `cjpeg` at random settings, their structure rearranged at random; 3,000 of small pictures damaged at random | 1,373 and 356 drawn; largest difference 2; no crash, and no planted mark in a PNG |

What reaches the page is the pixels. No byte of the JPEG is copied. The rule settles what this checker shows. It does
not promise what another program shows of the same file, which is why the issuer encodes the picture itself, in sRGB and
without a color profile, and whoever approves it looks at the drawn PNG.

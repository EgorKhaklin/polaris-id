# Producing the Polaris ID site

These are offline tools. A checkout already has the assets needed for the
website. [Preview instructions](../../site/README.md) cover the local server,
route choices, reduced motion and the tests. See [credits](credits.md) for
the sources and terms of the artwork.

Run the commands below from the repository root in a shell with Python 3.12,
Node, Playwright with Chrome and the WebP utilities on the path. Keep the render directory separate from the deployed files. For a
test render, point `POLARIS_SITE` at a working copy of the published directory.

```sh
export POLARIS_SITE="$PWD/site"
export POLARIS_SET="$PWD/build/courtyard"
export POLARIS_ART_OUT="$POLARIS_SET/proofs"
tools="$PWD/DEVNOTES/courtyard"
mkdir -p "$POLARIS_SET" "$POLARIS_ART_OUT"
```

To check the preview catalog and page aliases, run
`python3 "$tools/preview_test.py"` with the variables above.

## Door and artwork

- `threshold.py` uses NumPy and `cwebp` to make a height map of the owl
  from the project seal. Check the output before copying it to
  `$POLARIS_SITE/cathedral/escutcheon.webp`.
- `node "$tools/frontispiece.cjs" "$POLARIS_ART_OUT"` exposes the same
  joinery for the CSS fallback at six aspect ratios. The owl has its own
  alpha channel. Keep it separate so it disappears in one piece.
- [The press](press/README.md) makes the banners, the preview of every shared
  link, the picture at the head of the README and the repository image, and
  checks them. `press.test.cjs` runs that check.
- `letters.py` uses Blender to mesh the existing letter outlines for the
  footer. `seal.py` and `impression.cjs` make the wax seal.

## Room and stills

- `wall.py` makes the lit wall behind the dial from `limestone.webp`, with the
  shadow the dial throws on it. If the dial gets another size inside its
  canvas, or its light another side, the wall is made again.
- `air.py` makes the soft copy of a room. It stands behind the sphere,
  and holds the place of a photograph until that has loaded. Never lay
  it under a sharp picture that is half faded: every bright edge gets a halo.
- One scene dissolves into the next. `athena` and `masque-tall` carry their
  photograph on by 731 rows at each end, so the dissolve takes place in dark
  stone and wood, clear of the hand, the flame and the mask. The
  link artwork uses `masque`, as it was taken. `floor` is the cloister's own
  floor: its first 260 rows are the last 260 of `cloister`.
- `unlit.py` takes the candle's light out of `masque-tall` and leaves the moon's.
  `airfield.js` lays that over the table until the candle is lit. Make it again
  whenever `masque-tall` changes.
- `lamp.py` lights the statue. It gives the stone of `athena` a rough shape,
  puts out the warm light on it for `athena-dusk`, and lights every place on the
  way of one lamp for `lamp`: brow, shoulder, arm, owl and hand. As the page is
  scrolled, a pool of that light (`.pool` in `site/concert.css`) goes the same
  way over the dark print. Without motion the page shows `athena`.
- `site/offering.js` carries the same camera from the owl to the rose.
  Hold on the man through both lines, then descend to the invitation
  without further lateral motion. The generated `athena-west` extends
  `athena-dusk` into the adjoining bay. The rail, sill and intermediate
  posts share one projection behind the owl. On the 1672 px print the
  posts at x = 1009 and 1106 give the spacing. At x = 1009 the rail and
  sill are near rows 1205 and 1301. Their slopes are -0.066 and -0.053.
  Keep the left window clear of branches. One `airfield.js` canvas spans
  both sides. Trace the openings from the same origin, 731 rows down.
  The moving light uses the same `rose` photograph twice. Both it and
  `rose-tall` include the generated left palm and thumb around the stem.
  Run `revise.cjs` after changing either print or the adjoining bay.
  The high-resolution `rose-bloom` rotates around the grip and stays in
  shadow until the lamp arrives. The generated `rose-marble` detail follows the
  cheek under the lamp. Reduced motion uses the still `rose` or `rose-tall`.
- `vault.cjs` photographs the vault of the flight (`cathedral.js`) from the scene itself, without
  the card: `take/vault`, `take/vault-tall` and `take/vault-small`. They stand there until the
  flight is drawn, in the menu and for visitors who prefer reduced motion. Run it again when the
  church changes, so that no older one is ever seen.
- `embers.py` lets the light of a candle gallery fall off towards its floor,
  blue first and red last, so no flame ends as a gray spot on stone. That
  gallery stood behind the reader until the table took its place.
- `ledge.py` models the oak table and candles from the previous reader scene.
  The current reader, attached keypad and wallet share the model in
  `site/reader.js`. Regenerate `reader`, `reader-bare`, `reader-rest`,
  `reader-refused` and `wallet` together with `stills.cjs`. The phone layers
  over the bare reader for visitors who prefer reduced motion.
- `keys.py` models the sixteen keys beside the list of tested projects, each
  with the shadow it throws on the wall. `keys` is its sheet: eight to a row.
- `polestar.py` works out the star of the not-found page as a lens would take it.
- `charter.py` strikes the owl into the wax of the charter on the rights page,
  under the light that falls on the photograph.
- `lancets-dark` and `lancets-lit` are one wall with five windows, before and
  after their lamps are lit: five columns of 434 pixels, each window in the
  middle of its own. The two are alike wherever the light does not reach, so a
  window can be faded by itself.
- `lancets-glow` is the same wall in the light of all five lamps: its stones,
  sills and shafts, relit from the five sills. The glass in it is left plain,
  since the page never shows that part of it.
- `desk-tall` and `cloister-high` are the desk and the cloister
  carried on past the edge of the first photograph, for upright
  windows and for the walk from one scene into the next.
- `seal-lit` is the wax seal cut out of `desk-tall` and lit from the candle's
  side. The contact page lays it over the seal once a message has been sent.
  Make it again whenever `desk-tall` changes. It has no source of its own.
- `lampout.py` puts out the lamps of the cloister and of its floor, so that the
  pole star, the snow and one lit arch are the light in the last scene. Its
  prints are `cloister-night` and `floor-night`. `cloister-high` and `floor` are
  their originals, with the lamps lit, and no page shows them.
- `horizon.py` cuts the open sky behind the arch out of the first of them
  (`sky-edge`), and `site/firmament.js` turns the sky inside that edge. It also
  cuts the near sill and the wet floor (`sill`, `sill-edge`), which no page
  shows: at the end the picture holds still and only the name comes up.
- `trail.py` lays the footprints over the snow, in the perspective of the court.
  Its line of output is the path `trail` in `site/index.html`.
- `sparks` at the head of `site/dust.js` is the one switch for the gold flecks
  on the name.
- After a change to a photograph in `cathedral/`, `prints.sh` makes its AVIF
  copy.
- `halves.cjs` makes the pictures in `cathedral/s`, `cathedral/tower/s` and two in
  `cathedral/night/s`: half as wide and as high, for phones. All of them lie in a phone's memory at
  once, so nothing is made again while the page moves. `s/cloister-court` is the court at 1,672
  pixels (`cwebp -resize 1672 0 -q 90`).
- `stills.cjs` prints the first pose of the reader, the age dial, the sphere
  and the card from the live scenes, with real transparency. Run it with a
  preview open whenever one of them changes, and copy the card's geometry that
  it reports into `VIEWS` in `site/bp.js`. A print holds the place until its
  scene is drawn, on every load and every refresh, so the two have to agree.

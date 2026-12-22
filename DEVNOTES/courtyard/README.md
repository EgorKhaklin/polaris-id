# Producing the Polaris ID site

These are offline tools. A checkout already has the assets needed for the
website. [Preview instructions](../../site/README.md) cover the local server,
route choices, reduced motion and the tests. See [credits](credits.md) for
the sources and terms of the artwork and audio.

Run the commands below from the repository root in a shell with Python 3.12,
Node, Playwright with Chrome, FFmpeg, ffprobe and the WebP utilities on the
path. Keep the render directory separate from the deployed files. For a
test render, point `POLARIS_SITE` at a working copy of the published directory.

```sh
export POLARIS_SITE="$PWD/site"
export POLARIS_SET="$PWD/build/courtyard"
export POLARIS_ART_OUT="$POLARIS_SET/proofs"
tools="$PWD/DEVNOTES/courtyard"
mkdir -p "$POLARIS_SET" "$POLARIS_ART_OUT"
```

To check the preview catalog, page aliases and media ranges, run
`python3 "$tools/preview_test.py"` with the variables above.

## Door and artwork

- `threshold.py` uses NumPy and `cwebp` to make a height map of the owl
  from the project seal. Check the output before copying it to
  `$POLARIS_SITE/cathedral/escutcheon.webp`.
- `node "$tools/frontispiece.cjs" "$POLARIS_ART_OUT"` exposes the same
  joinery for the CSS fallback at six aspect ratios. The owl has its own
  alpha channel. Keep it separate so it disappears in one piece.
- `node "$tools/press.cjs" "$POLARIS_SET/press" --all` makes the offline
  artwork studio, crops, size index, platform icons and GitHub preview.
  [The kit guide](press-kit.md) explains the formats. Running `press.cjs`
  without arguments writes the public artwork into the site and the
  repository image into `.github/`. `icons.cjs` makes the public icons.
- `letters.py` uses Blender to mesh the existing letter outlines for the
  footer. `seal.py` and `impression.cjs` make the wax seal.

## Sound

Use a dedicated build directory. The first pass fetches just the 83 files
in [sound/sources.json](sound/sources.json) and checks their hashes. Later
renders verify them offline. The tested packages were NumPy 2.5.5,
SciPy 1.18.1 and SoundFile 0.14.0. The render uses FFmpeg with libmp3lame.

```sh
mkdir -p "$POLARIS_SET/audio"
(
    cd "$POLARIS_SET/audio" || exit 1
    python3 "$tools/sound/prepare.py" &&
    sh "$tools/sound/render.sh"
)
```

Listen to `Vigil.flac` and `Threshold.flac` together. Only `vigil.mp3` and
`threshold.mp3` go in the site directory. The two playback tracks start
together on Enter. The live score plays on through the film and fades when it
ends, so there is no audio track in the picture files.

## Room and stills

- `wall.py` makes the lit wall behind the dial from `limestone.webp`, with the
  shadow the dial throws on it. If the dial gets another size inside its
  canvas, or its light another side, the wall is made again.
- `air.py` makes the soft copy of a room. It stands behind the sphere,
  and holds the place of a photograph until that has loaded. Never lay
  it under a sharp picture that is half faded: every bright edge gets a halo.
- One scene dissolves into the next. `athena` and `masque-tall` carry their
  photograph on by 731 rows at each end, so the dissolve takes place in dark
  stone and wood, clear of the hand, the flame and the mask. The film and the
  link artwork use `masque`, as it was taken. `floor` is the cloister's own
  floor: its first 260 rows are the last 260 of `cloister`.
- `unlit.py` takes the candle's light out of `masque-tall` and leaves the moon's.
  `airfield.js` lays that over the table until the candle is lit. Make it again
  whenever `masque-tall` changes.
- `lamp.py` lights the statue. It gives the stone of `athena` a rough shape,
  puts out the warm light on it for `athena-dusk`, and carries one lamp past
  it: `lamp-brow`, `lamp-arm`, `lamp-owl` and `lamp-hand`. The page lays the
  four over each other as it is scrolled. Without motion it shows `athena`.
- `altar.py` models the altar in the camera of the nave's photograph.
  `mend.py` sets it in place and redraws the candles that ran together, each
  with one wick and one flame. Keep the list of flames in `site/nave.js` on
  the same wicks. Both run in Blender, and the first lines of each give the
  command.
- `embers.py` lets the candle gallery behind the reader go out towards its
  floor, blue first and red last, so no flame ends as a gray spot on stone.
- `ledge.py` models the stone under the reader, with its candles, in the
  camera of `site/reader.js`: once as they burn, and once burned low, for a
  card that is refused. The angles of the reader (`stand`) and the frame of
  `.ledge` in `site/reader.css` have to agree with it.
- `charter.py` strikes the owl into the wax of the charter on the rights page,
  under the light that falls on the photograph.
- `lancets-dark` and `lancets-lit` are one wall with five windows, before and
  after their lamps are lit: five columns of 434 pixels, each window in the
  middle of its own. The two are alike wherever the light does not reach, so a
  window can be faded by itself.
- `lancets-glow` is the same wall in the light of all five lamps: its stones,
  sills and shafts, relit from the five sills. The glass in it is left plain,
  since the page never shows that part of it.
- `desk-tall`, `cloister-high` and `ribs-tall` are the desk, the cloister and
  the vault carried on past the edge of the first photograph, for upright
  windows and for the walk from one scene into the next.
- `seal-lit` is the wax seal cut out of `desk-tall` and lit from the candle's
  side. The contact page lays it over the seal once a message has been sent.
  Make it again whenever `desk-tall` changes. It has no source of its own.
- `vault.cjs` paints `ribs-tall` from `ribs`: one lit window, its shaft down to
  the open card, and the next bay of the ceiling above.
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
  copy, the small print for a quick first exposure and the maps the scenes use.
- `stills.cjs` prints the first pose of the reader, the age dial, the sphere
  and the card from the live scenes, with real transparency. Run it with a
  preview open whenever one of them changes, and copy the card's geometry that
  it reports into `VIEWS` in `site/bp.js`. A print holds the place until its
  scene is drawn, on every load and every refresh, so the two have to agree.

## Film

The browser animation can run on the committed meshes and stills. The
offline path uses more samples and a dense camera sequence. The render
directory holds the intermediate models, camera, lighting and frames.
These are large. Do not serve them from the web root.

1. In Blender, `model.py` builds the entrance and associated meshes.
   `walk.cjs`, `mantle.cpp` and `drape.cpp` prepare the moving figure
   and cloth. The live camera and the offline camera both read
   `flight.js` and `stride.js`.
2. In [unreal/](unreal/), `surfaces.py` prepares the texture maps,
   `carve.py` prepares reliefs and `west.py` assembles the FBX pieces
   and `West.blend` in Blender. `radiance.py` runs on that file and
   writes the lighting back to the pieces. Build `radiance.cpp` and
   `depth.cpp` as C++17 with Embree 4 and TBB. Put the executables in
   `POLARIS_SET`. The Metal detail tools are for offline material studies.
3. Copy `unreal/Polaris.uproject` and its `Config` into a scratch Unreal
   Engine 5.9 project. Run the editor's Python commandlet on `build.py`.
   Make a camera directory under `POLARIS_SET`. Run `node exposures.cjs film`
   from `unreal/`, then run the commandlet on `picture.py`. Render the
   sequence `/Game/West/Plate.Plate` on `/Game/West/Courtyard` with
   `/Game/West/PlateConfig.PlateConfig` through Movie Render Queue.
4. Keep `camera/lens.json` paired with its own `prints/Plate` directory.
   Once rendering is complete run `python3 register.py film` from `unreal/`
   to check that every exposure exists and write the sequence manifest.
   Use an independent set and the `web` mode for the sparse browser stills.
   Never register a web camera path against a film sequence.
5. From the repository root, composite a format and make its playback files.
   With `POLARIS_SET` unset, `record.cjs` uses the sparse browser stills.
   Repeat with `tall`, `square` and `scope` for the other framings.

```sh
node "$tools/record.cjs" "$POLARIS_SET/frames" wide walk 11
sh "$tools/encode.sh" "$POLARIS_SET/frames" "$POLARIS_SET/film" wide
sh "$tools/encode.sh" "$POLARIS_SET/frames" "$POLARIS_SET/film" wide compact
```

Check 1,896 frames at 60 fps, the first and last shots, the handoff to
the live room and the transfer size before publishing. The encoder accepts
`WIDTH`, `CRF` and `PRESET` overrides. Keep the selections in `film.js`
consistent with the available files.

The site plays a shorter cut of each compact file. `cut.sh` dissolves the moon
straight into the lit cathedral and leaves out 7.5 seconds between them, so
1,446 frames remain. `film.js` states the same cut. The score enters 7.5 seconds
in, and the field recording moves on by as much at the join, so every later cue
keeps its place in the score. The live courtyard plays the whole walk.

```sh
sh "$tools/cut.sh" "$POLARIS_SET/film/compact/passage-wide.mp4" site/film/compact/passage-wide.mp4
```

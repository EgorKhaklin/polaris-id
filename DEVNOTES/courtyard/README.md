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
together on Enter. The live score fades after the card lands, so there is
no audio track in the picture files.

## Room and stills

- `altar.py` models the altar in the camera of the nave's photograph.
  `mend.py` sets it in place and redraws the candles that ran together, each
  with one wick and one flame. Keep the list of flames in `site/nave.js` on
  the same wicks. Both run in Blender, and the first lines of each give the
  command.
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

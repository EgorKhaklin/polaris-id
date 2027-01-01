# Polaris ID website

Cloudflare serves this directory at [polaris-id.org](https://polaris-id.org/)
after a merge to `main`. The committed files are the deployment. The
[Worker configuration](../wrangler.jsonc) handles clean URLs and the
missing page. GitHub Pages redirects the old project address.

## Run a local copy

From the repository root, run the following command with Python 3.12.

```sh
POLARIS_SITE="$PWD/site" python3 DEVNOTES/courtyard/preview.py --port 4733 --reload --review
```

Visit `http://127.0.0.1:4733/` or use `/__phone` to check a small viewport.
In the phone preview, select **Man with the rose** or open
`/__phone?model=iphone-14#rose` to see the second statue at 390 × 844.
The server sends the policy in [`_headers`](_headers). It serves static files
only. Keep scripts, fonts and images on the same origin. Keep inline scripts and styles out of the pages and
mirror policy changes in [vercel.json](vercel.json).

## The opening

| Address | Behavior |
| --- | --- |
| `/` | On a first visit the closed doors hold for 0.84 seconds, including the fade of the whole owl. The room, type, card and controls begin their entrance as the doors turn over 2.4 seconds. The opening is silent. |
| `/?doors` | Replays the short opening, even with a visit recorded in session storage. Scrolling, tapping or typing gives the page back immediately. |
| `/#how-it-works`, `/#reader` | Go straight to a section. Fragment links, reduced motion and data saver bypass the doors. |

[`pre.js`](pre.js) selects a path before paint. [`joinery.js`](joinery.js)
and [`portal.js`](portal.js) draw the automatic doors. The alternative CSS
hinges use the same camera curves and separate images of the wood and the seal.
[`bp.js`](bp.js) cues the room and PC-0001 card, manages the lens and
coordinates the pinned section.

## Pages and shared assets

- [index.html](index.html) introduces the project and the PC-0001 reference
  design. One light carries the story from the statues to
  the reader. It leaves the crack in the marble, lights the wax seal of the
  invitation, stands over the armillary sphere as the Pole Star, lights the
  candle beside the mask and settles on the star of the card.
  [offering.js](offering.js) prepares the statues, the rose and the crack.
  [passage.js](passage.js) times the scenes by the scroll and draws the
  invitation under one moving lamp. Without WebGL the invitation is a still
  picture. With reduced motion every section stands by itself.
  The reader illustrates three card verification outcomes. Its wallet tap
  and optional holder check are simulations. The latter compares two presenters
  with the same PIN and illustrates a signed answer after a local match.
  These scenes use no NFC, sensors, biometric data or real credentials.
  Keep evidence statements in sync with
  [claims.json](../docs/reference/claims.json) and the linked primary documents.
- [contact.html](contact.html) opens a mail draft without scripts. With scripts
  it sends to `POST /api/contact` through the [Worker](../worker/). The public
  address in the draft and on [privacy.html](privacy.html) is
  `egor@polaris-id.org`. The verified Worker destination is configured separately.
- [404.html](404.html), contact, privacy and the guides use [folio.js](folio.js) and the
  scene effects in [airfield.js](airfield.js). The home page uses
  [cinema.js](cinema.js). Motion starts when a scene becomes visible. The
  control effects and transitions live in `controls.*` and `page-dust.*`.
- The guide scenes use a 1672 × 941 reference frame. Keep the canal rail,
  seal and hourglass aligned with their masks in [airfield.js](airfield.js).
  The hourglass uses [empty-glass.webp](cathedral/empty-glass.webp), a
  288 × 472 crop at (1160, 232). The upper bulb drains over 36 seconds
  and the last grains fall for 3.45 seconds. The clock pauses when the
  menu covers it or it leaves the viewport. Reload to replay it.
- `card/` contains the reference renders, layers and drawings. `cathedral/` holds the scenes, meshes, reliefs and fallback stills.
  Browsers reuse pictures in both for a day. Give a picture a new name when a
  script depends on its geometry and that changes.
  See the [production notes](../DEVNOTES/courtyard/README.md) and
  [credits](../DEVNOTES/courtyard/credits.md) before changing artwork.
- `share/` contains a landscape, a banner and a square image for each page, and
  for four pages one without words for search results.
  [The press](../DEVNOTES/courtyard/press/README.md) makes them and writes the
  preview tags of every page; `press/build.cjs check` says what is missing or old.
  Name only the landscape one in `og:image`. Some apps show every image a
  page offers.
  `og.png` is retained for existing links. The [repository image](../.github/social-preview.jpg)
  is a separate 1280 × 640 composition. `site.webmanifest`, the tab icon and
  the touch icons use the Polaris star. The Helm chart's icon
  is `icon-512.png`. `polaris_logo.webp` and `polaris_logo_clean.png` are the
  earlier logo, kept for released links.
- [tokens.css](tokens.css) shares design tokens with the application.
  [fonts/](fonts/) contains local cuts of Inter, JetBrains Mono and Cinzel
  with their licenses. [vendor/](vendor/) carries Lenis with its MIT license.
  Keep the OpenID Certified mark identical to its copy in `docs/assets/`.
- Keep repository links on the published pages absolute. Maintain the public
  routes in `sitemap.xml`, crawler rules in `robots.txt`, the overview in
  `llms.txt`, and the existing IndexNow and `.well-known/` files.

## Verify a change

Run `node DEVNOTES/courtyard/revise.cjs` from the repository root after
editing a script, stylesheet or shared logo to update the asset URLs.
Run the checks below from the same directory. The first tests step a simulated display clock,
without a browser, to check the opening, the shared resolution clock, that scenes are built only while the page is still and
that smoke is never cut off.

```sh
node --test DEVNOTES/courtyard/*.test.cjs worker/*.test.mjs
python3 -m polaris_checks.run
bash scripts/polaris-link-check.sh --ci
```

Also check a first visit and a repeat visit on desktop and phone, a
keyboard-only navigation, reduced motion and a session without WebGL.

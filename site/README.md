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
The server sends the policy in [`_headers`](_headers) and accepts media range
requests. It serves static files only. Keep scripts, fonts, media and images
on the same origin. Keep inline scripts and styles out of the pages and
mirror policy changes in [vercel.json](vercel.json).

## The two openings

| Address | Behavior |
| --- | --- |
| `/` | On a first visit the closed doors hold for 1.57 seconds, including the fade of the whole owl. The room, type, card and controls begin their entrance as the doors turn over three seconds. The opening is silent. |
| `/?doors` | Replays the short opening, even with a visit recorded in session storage. Scrolling, tapping or typing gives the page back immediately. |
| `/?intro` | The footer's **Watch the film** link, absent under reduced motion. Enter starts the walk, original score and effects as soon as the picture can run to its end. A film that cannot load or play dissolves into the page. The header and controls return when it ends. A scroll, tap or key hands the page back at any time. |
| `/?intro&render=live` | Uses the real-time courtyard for inspection. The usual screening uses a silent H.264 picture where supported. |
| `/#how-it-works`, `/#reader` | Go straight to a section. All fragment links and reduced motion bypass both openings. Data saver bypasses the automatic doors. |

[`pre.js`](pre.js) selects a path before paint. [`joinery.js`](joinery.js)
and [`portal.js`](portal.js) draw the automatic doors. The alternative CSS
hinges use the same camera curves and separate images of the wood and the seal.
[`bp.js`](bp.js) cues the room and PC-0001 card, manages the lens and
coordinates the pinned section. The longer film loads its scripts and sound
only on the screening path. [`overture.js`](overture.js) coordinates playback,
[`film.js`](film.js) selects the picture and [`score.js`](score.js) fades the score.

## Pages and shared assets

- [index.html](index.html) introduces the project and the PC-0001 reference
  design. The reader is a local illustration of three verification outcomes.
  It never requests a credential. Keep evidence statements in sync with
  [claims.json](../docs/reference/claims.json) and the linked primary documents.
- [contact.html](contact.html) opens a mail draft without scripts. With scripts
  it sends to `POST /api/contact` through the [Worker](../worker/). The public
  address in the draft and on [privacy.html](privacy.html) is
  `egor@polaris-id.org`. The verified Worker destination is configured separately.
- [404.html](404.html), contact and privacy use [folio.js](folio.js) and the
  scene effects in [airfield.js](airfield.js). The home page uses
  [cinema.js](cinema.js). Motion starts when a scene becomes visible. The
  control effects and transitions live in `controls.*` and `page-dust.*`.
- `card/` contains the reference renders, the arrival sequence, layers and
  drawings. `cathedral/` holds the scenes, meshes, reliefs and fallback stills.
  Browsers reuse pictures in both for a day. Give a picture a new name when a
  script depends on its geometry and that changes.
  See the [production notes](../DEVNOTES/courtyard/README.md) and
  [credits](../DEVNOTES/courtyard/credits.md) before changing artwork or audio.
- `share/` contains landscape, banner and square images for each page.
  Name only the landscape one in `og:image`. Some apps show every image a
  page offers.
  `og.png` is retained for existing links. The [repository image](../.github/social-preview.jpg)
  is a separate 1280 × 640 composition. `site.webmanifest`, the tab icon and
  the touch icons use the Polaris star. The console and Helm chart also
  reference `polaris_logo.webp` and `polaris_logo_clean.png`.
- [tokens.css](tokens.css) shares design tokens with the application.
  [fonts/](fonts/) contains local cuts of Inter, JetBrains Mono and Cinzel
  with their licenses. [vendor/](vendor/) carries Lenis with its MIT license.
  Keep the OpenID Certified mark identical to its copy in `docs/assets/`.
- Keep repository links on the published pages absolute. Maintain the public
  routes in `sitemap.xml`, crawler rules in `robots.txt`, the overview in
  `llms.txt`, and the existing IndexNow and `.well-known/` files.

## Verify a change

Run from the repository root. The first tests step a simulated display clock,
without a browser, to check the opening, the film's start and early exit, the
shared resolution clock, that scenes are built only while the page is still and
that smoke is never cut off.

```sh
node --test DEVNOTES/courtyard/*.test.cjs worker/*.test.mjs
node DEVNOTES/courtyard/unreal/clearance.cjs
python3 -m polaris_checks.run
bash scripts/polaris-link-check.sh --ci
```

Also check a first visit and a repeat visit on desktop and phone, a
keyboard-only navigation, reduced motion and a session without WebGL.
Watch the optional film through the handoff and listen for the final fade.

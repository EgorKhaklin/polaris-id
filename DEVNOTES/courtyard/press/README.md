# Banners and link previews

Run the commands in this folder. The plates are large and stay outside Git, in `build/`.

One file says everything: `art.json`. Which page shows which artwork (`routes`), how the picture stands in each shape, which line goes with it, every size with its weight limit, and the words for the picture (`alt`).

```
node plates.cjs ../../../build/courtyard/plates w16,og,x2,uw,b3,sq,p45,p916,s-uw,s-b3,s-sq,s-p45
                                          stills of the scenes, drawn by the site itself in each shape
node compose.cjs OUT pages all            proofs to look at
node build.cjs site                       the 28 pictures in share/, og.png, and the tags in the head of every page
node build.cjs github                     .github/social-preview.jpg
node readme.cjs ../../../docs/assets      the head of README.md, wide and for phones; the new names go into README.md and docs/reference/claims.json
node build.cjs kit OUT 1/3                every size (run 1/3, 2/3, 3/3 side by side); ONLY=story makes only files with that in their name
node gallery.cjs OUT                      OUT/index.html: every page as a shared link in eleven apps, and every size
node build.cjs check OUT                  everything; ends with an error if something is wrong
node apple.cjs OUT                        Apple's own link preview reads every page (only on a Mac; nothing leaves the computer)
```

- **A new page** is found by itself. Until it has a line in `routes` and artwork of its own, it borrows `fallback`, and `check` says so.
- **Versions:** every address carries `?v=` and the start of the picture's own hash. A new picture has a new address, so an app that kept the old one asks again. Apps that remember the page itself need their refresh tool: Facebook's Sharing Debugger, LinkedIn's Post Inspector, Telegram's @WebpageBot.
- **One `og:image` per page.** Discord shows all it finds.
- **Sharpness:** `plates.cjs` gives its own window the site's scripts without the limits that keep visitors' computers fast. If one of those places changes in the site, it stops and says which.
- **Painted pages** (contact, canal, hourglass, seal, candle, scroll, moon) come from pictures 1672 to 2508 px wide. Above about 1700 px they are enlarged, in the 4K master up to 2.4 times. Home and the eleven scenes are drawn in full 4K.
- Needs Node, Chrome (`CHROME` names another one), ffmpeg, cwebp and cjpeg. Baskerville comes with macOS: on another system the letters would change. `check` needs only Node.

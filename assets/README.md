# assets

## `mask.png` — optional identity base texture

`mask.png` is a monochrome Guy Fawkes mask generated for this project. It is used
as the **base layer** of the ASCII identity:

1. the file is decoded from its bytes (format sniffed, so a JPEG saved with a
   `.png` name still loads);
2. luminance is resampled into the same grid the procedural field uses;
3. the glyph ramp follows the artwork, so the animation traces the supplied mask;
4. a dimmed copy of the image is drawn behind the glyphs.

The layer is optional. If the file is missing, unreadable or almost entirely
black, the procedural model in `src/animation/mask.rs` is used instead and the
status line says so.

### Replacing it

- Put your own image at `assets/mask.png`, or
- set a path in **Settings → Identity carrier → image**, or
- set the `LULZ_MASK_TEXTURE` environment variable.

Then press **reload texture**. Square, high-contrast images with a dark
background work best; the loader normalises brightness against the brightest
pixel, so a mask that fills the frame reads clearly.

Lookup order: configured path → `LULZ_MASK_TEXTURE` → `assets/mask.png` beside
the executable → `assets/mask.png` in the working directory → the copy embedded
in the binary. The embedded copy means a moved or standalone executable still
has its identity layer.

### Procedural fallback

The fallback is generated from an analytic shape model (rounded skull, tapered
chin, eye sockets with rims, brow arcs, moustache curls, nose and mouth), sampled
into a glyph grid and animated with a scanline, deterministic CRT noise, faint
glow and an occasional clipped glitch band. It renders at any size and needs no
image decoding.

The original Pinterest reference image seen during development was never part of
this repository and is not redistributed here; the bundled `mask.png` is an
original asset created for this project.

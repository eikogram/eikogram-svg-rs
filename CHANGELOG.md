# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.3] — 2027-01-01

### Added

- `conform` module: Rust SVG 2 Candidate Recommendation secure-static
  conformance lens returning diagnostics-v1 reports (profile
  `svg_2_secure_static`, alias `svg-secure-static`): processing rules
  (script, animation, interaction, event handlers, CSS references) and
  external-reference rules (fragments and data: image URLs allowed to depth
  3; network/relative/CSS references rejected).

## [Unreleased]

### Added

- SVG hardening/fidelity modules adopted from Photocraft's `craft-svg`
  (MIT OR Apache-2.0; see `NOTICE`): `simple_css` + `selector_index` CSS
  subset with matching budget, `doc_style` presentation/stylesheet/inline
  cascade with unit and `viewBox`/`preserveAspectRatio` helpers, `sniff` +
  `svgz` bounded single-gzip-layer SVGZ and encoding detection, `guard` +
  `preflight` pre-parse limits (entities, attributes, depth, nodes, DTD),
  `color`, `transform_compat`, `affine`, and the validated `embedded_image`
  resolver (data URLs only, pixel/byte/work budgets, external references
  refused). New pure-Rust dependencies: `data-url` and `flate2` (rust
  backend).

### Other

- Release
- Gradient/alpha paint vocabulary behind the gradients feature ([#199](https://github.com/eikogram/eikogram-svg-ruby/pull/199))

### Other

- Gradient/alpha paint vocabulary behind the gradients feature ([#199](https://github.com/eikogram/eikogram-svg-ruby/pull/199))

### Other

- Add the rasterization lane to eikogram: Drawing -> eikopixel Surface (raster feature) ([#165](https://github.com/eikogram/eikogram-svg-ruby/pull/165))

### Other

- Fix for #1520: The eikogram-ffi native renderer omits the root SVG viewBox, breaking parity with emfsvg's corrected Ruby renderer. ([#147](https://github.com/eikogram/eikogram-svg-ruby/pull/147))
- Release
- Claricle-svg + claricle hub + eikogram traits (eikogram/eikogram-svg-ruby#143)

### Other

- Claricle-svg + claricle hub + eikogram traits (eikogram/eikogram-svg-ruby#143)

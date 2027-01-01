# eikogram-svg

The **SVG format model** for the
[Eikogram Drawing Model](https://github.com/eikogram/eikogram-rs): a
structured SVG tree (elements, ordered attributes, text, CDATA, comments,
processing instructions, DOCTYPE, XML declaration) with decode
(XML bytes → model) and serialize (model → bytes), the vector-manipulation
engine, and the `eikogram` projection (`ToDrawing` / `FromDrawing`).

**Serializer fidelity is the core feature.** The serializer reproduces the
Ruby producers' SVG output byte-for-byte on the corpus. Two explicit
profiles exist — never a compromise between them:

* `Profile::RubyXml` — the eikogram-svg writer's engine semantics
  (`Leptris::XML.parse(content).root.to_xml`, i.e. libxml2 element
  serialization with indent 0). Emits the root subtree only.
* `Profile::EmfsvgSvgBuilder` — emfsvg's renderer serializer semantics
  (`Emfsvg::SvgBuilder`, lib/emfsvg/svg_builder.rb). Emits the whole
  document (declaration, prolog, root, epilog) with SvgBuilder's escaping.

## Features

| feature     | effect                                                                 |
|-------------|------------------------------------------------------------------------|
| `default`   | the SVG format model and the vector-manipulation engine               |
| `gradients` | gradient ingest/emission and the opacity attributes (`eikogram/gradients`) |

## Usage

```toml
[dependencies]
eikogram-svg = "0.2"
```

## Hardening and fidelity helpers

Adopted from Photocraft's [`craft-svg`](https://github.com/storytold/craft-libs)
(MIT OR Apache-2.0; EffectCraft contributors; see [`NOTICE`](NOTICE)), adapted
to the eikogram-svg model:

* `sniff` / `svgz` — SVG magic sniffing, bounded single-gzip-layer SVGZ
  unpacking and UTF-8/UTF-16/ISO 8859-1 encoding detection;
* `guard` / `preflight` — pre-parse limits for entity expansion, attribute
  work, nesting depth, node count and DTD policy, with a shared allowance for
  embedded documents;
* `simple_css` / `selector_index` — a compatibility CSS subset parser with
  indexed selector matching and a `MatchBudget` work budget;
* `doc_style` — presentation-attribute + stylesheet + inline-`style` cascade,
  percentage/unit length resolution, paint references and `viewBox` /
  `preserveAspectRatio` transforms (with `affine::Affine`);
* `color` / `transform_compat` — CSS colour parsing and permissive SVG
  transform-list recovery;
* `embedded_image` — the validated embedded-image resolver: data URLs only,
  raster pixel/byte/work budgets, embedded SVG/SVGZ limits and refusal of
  external references.

## Links

* crates.io: <https://crates.io/crates/eikogram-svg>
* the Eikogram Drawing Model: <https://github.com/eikogram/eikogram-rs>
* License: BSD-2-Clause

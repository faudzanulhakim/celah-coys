---
colors:
  ground: { value: "#e4e8e6", job: "cool mist page background, soft radial light" }
  surface: { value: "#fbfcfb", job: "evidence ledger and archive rail, soft rounded surface with a gentle shadow" }
  ink: { value: "#16191d", job: "primary ink on the ledger" }
  muted: { value: "#5f666d", job: "quiet labels, times, evidence notes" }
  hairline: { value: "#e0e5e0", job: "rules between ledger rows" }
  accent: { value: "#e8321e", job: "red light from the impact point: Scan button, KEV, Danger verdict" }
  on-accent: { value: "#ffffff", job: "text on the Scan button" }
  error: { value: "#d92d20", job: "Danger verdict and confirmed CVEs" }
  warning: { value: "#b54708", job: "Likely verdict and missing headers" }
  success: { value: "#067647", job: "Safe verdict and unaffected components" }
typography:
  display: { value: "Archivo, system-ui, sans-serif", job: "wordmark, giant verdict on the glass field, metric and CVSS numbers; tight -0.032em tracking", substitute: "system-ui" }
  body: { value: "Archivo, system-ui, sans-serif", job: "the whole interface", substitute: "system-ui" }
  mono: { value: "IBM Plex Mono, ui-monospace, monospace", job: "domains, CVE IDs, raw evidence, monitoring clock only", substitute: "ui-monospace" }
spacing:
  gutter: { value: "20px", job: "distance from the glass field to the archive rail and ledger, a breathing composition" }
  stack: { value: "16px", job: "finding and archive row padding" }
  section: { value: "40px", job: "distance between ledger sections" }
rounded:
  input: { value: "16px", job: "input and Scan button softly rounded on the floating frosted bar" }
  chip: { value: "16px", job: "frosted rounded crack-branch labels; full-pill status markers" }
---

# CELAH — DESIGN

Direction decision: user-picked (the crack/fracture motif was chosen on
2026-12-30 after a sequence of rejections: a plain document, a
lilac-magenta reskin, a stiff basalt slab, garish glowing glass, dated
clean realism, and a pine-coral SaaS hero, all judged uninteresting,
unmodern, characterless, and still AI-looking; execution of the
direction was delegated with an instruction to maximize the design
process). Diagnosis for this round: the cracks were previously only
decorative lines over a template frame; now the cracks are the data
structure itself.
Surface: Operate (a single-task scanner tool).
2026 system: Tactile Realism — one dominant physical object (an
aluminium-framed glass field) whose state changes with real data.

## Product direction

- Audience: website owners and small businesses, developers, and IT
  infrastructure teams monitoring public domains.
- Job: enter a domain, learn which components are exposed, where their
  versions are proven from, which CVEs match, and which version to
  update to.
- Primary action: one red Scan button in the glass field's bottom frame.
- Content inventory: the public-surface glass field (impact point, a
  crack branch per finding labeled with its CVE, a threat scale, the
  form in the frame), a verdict rail plus incident archive at the right
  edge, and a single-surface evidence ledger below (findings, stack,
  public surface).
- Trust surface: every crack branch is a real finding with its exact
  version evidence; a server banner never becomes a confirmed CVE;
  intact glass means no target yet, not a claim of safety.

Empty state: an intact aluminium-framed glass field, concentric stress
rings at the impact point, layer labels etched into the glass, an honest
empty incident archive.
Loading state: cracks spreading in stages from the impact point
following the three real scan stages, a light sweep traveling across the
glass, the target shown locked.
Error state: a specific message per cause (domain does not resolve,
non-public target rejected, timeout, HTTP error) in the glass field's
bottom frame.
Success state: a giant verdict in the glass, a crack branch per finding
(length from CVSS, thickness from EPSS, red for KEV) with a CVE label
pinned at the branch tip, the evidence ledger flowing below.

Signature interaction: the Scan button in the glass field's bottom frame
— when pressed, the impact point pulses, SVG crack branches draw outward
(stroke-dashoffset) following the three stages, and then the CVE label at
a branch tip can be clicked to scroll the page to its evidence detail
row in the ledger.

## Reference provenance

- https://earthquakelivemap.com/ shipped, a live earthquake map outside
  the security category; composition: a dark observation field
  dominating the screen with magnitude numbers as the first language;
  imagery: a real-data map/globe; interaction: click an event to fly to
  its point; content: magnitude/time/depth data; imagery object: a
  seismic globe; screenshot .slopbane/refs/earthquakelivemap.jpg
- https://teenage.engineering/products/op-1 shipped, the OP-1 field
  physical instrument; composition: a whole aluminium object centered in
  generous space with small printed labels; imagery: a real product
  photo; interaction: labeled physical buttons; content: instrument
  specification data; imagery object: an aluminium slab; screenshot
  .slopbane/refs/teenage-op1.jpg
- https://commons.wikimedia.org/wiki/File:Broken_car_window_truck_2015-09-14b.JPG
  shipped, a photo of vehicle glass cracked from an impact point;
  composition: the glass field filling the frame; imagery: a real
  fracture photo; interaction: none; content: radial and concentric
  crack patterns; imagery object: cracked glass; screenshot
  .slopbane/refs/broken-car-window.jpg
- https://www.beyondevidence.in/courses/forensic-physics?module=1
  shipped, forensic glass physics; composition: a learning module;
  imagery: fracture diagrams; interaction: interactive diagrams of crack
  patterns; content: the rule that radial cracks form first and
  concentric cracks surround the impact point; imagery object: glass
  diagrams; screenshot .slopbane/refs/beyond-evidence.jpg

## Visual traits

- EarthquakeLiveMap: the observation field dominates, the largest event
  number becomes the first language, color only encodes magnitude;
  rejected: stacked event cards and filter pills.
- Teenage Engineering OP-1: a whole physical aluminium object, small
  printed instrument labels, one red point, generous space without
  decoration; rejected: a product marketing page and stock photos.
- Wikimedia cracked glass: radial plus concentric fracture from one
  impact point filling the field; rejected: the photo itself as a pasted
  background.
- Forensic glass: radial cracks spreading outward, concentric cracks
  surrounding the impact, order readable from the pattern; rejected: a
  course costume and a login modal.
- CELAH: a {colors.ground} glass field in an aluminium frame | a locked
  impact point | real-data crack branches labeled with {rounded.chip};
  {colors.accent} light only from the impact and KEV.

## Reference skeletons

- EarthquakeLiveMap: title > event cards > globe map > table.
- OP-1: label nav > product sentence > whole-object photo >
  specifications.
- Wikimedia: archive nav > file title > photo > metadata.
- Beyond Evidence: module rail > material > diagram.
- CELAH (divergent): instrument strip > fracture glass field plus edge
  archive rail > single-surface evidence ledger; no nav, no marketing
  hero, no center column.

## Synthesis matrix

- EarthquakeLiveMap: taken — the dominant observation field and event
  numbers as the first language; developed — magnitude becomes the
  verdict plus a 4-level threat scale in the glass; refused — event
  cards and pills.
- OP-1: taken — the whole aluminium object, small printed labels, one
  red point; developed — an aluminium frame plus corner screws plus
  etched layer labels plus the form as a frame control; refused —
  product marketing.
- Wikimedia cracked glass: taken — radial-concentric fracture filling
  the field; developed — the pattern redrawn from scan data, not a
  photo; refused — a pasted photo background.
- Forensic glass: taken — the radial-spreading and
  concentric-surrounding rules; developed — as many stress rings as
  there are real threat levels, and a branch per finding; refused — a
  course costume.

Upgrade thesis: this combination is more defensible than each reference
because its fracture pattern is not an illustration — every branch is a
real CVE whose length, thickness, and color derive from CVSS, EPSS, and
KEV, with version evidence one click away in the ledger.
Physical structure: the target's public surface as a large
aluminium-framed glass field/viewport cracking from an impact point; the
form integrated into its bottom frame, the report flowing as a fracture
map then an evidence ledger, history as an edge incident-archive rail.
Owner eye loop: first render is a draft; screenshot hero and full page
compared against references and benchmarks; rebuild structure if it
reads as a section tour; owner verdict pending.

## Reference-derived directions

- A. Impact glass field (earthquake map + OP-1 + forensic fracture):
  smoked glass in an aluminium frame dominating, real-data cracks, a
  light ledger. CHOSEN — one physical object becomes the structure, the
  cracks visible from across the room.
- B. Surface globe (near the earthquake map): the target as a node
  globe. Rejected: the geography metaphor does not fit a domain, and it
  risks a dashboard costume.
- C. A fully light instrument slab (near OP-1): the whole page in light
  aluminium. Rejected: the Danger verdict loses the dark field where the
  impact light reads.
- D. A cracked-glass photo as the hero (near Wikimedia): dramatic but
  static. Rejected: the cracks would not change with the scan result, so
  they become decoration.

## Identity record

Product ritual: a website owner locks their domain at the impact point
once, reads its fracture map, then fixes the components its branches
point to.
Dominant object: the public-surface glass field in an aluminium frame,
with an impact point and real-data crack branches.
Not copied: EarthquakeLiveMap's globe and event cards, the OP-1 product
photo, the Wikimedia glass photo, and the previous CELAH SaaS hero were
deliberately not copied.
Taste profile: clean-elegant, modern and sophisticated with character, a
physical object as structure (the floor-plan, storefront, mahjong, and
slot-demo benchmarks), one strong accent; generic pastel, stiff
minimalism, and SaaS heroes are REJECTED-BEFORE.
Hero imagery: product object — the fracture glass field is the first
screen's main object; an Operate tool with no stock photos and no
generic illustration.

## Composition record

Composition arc: instrument strip (wordmark + monitoring clock + status)
> glass field (impact + fracture + frame form) > edge rail (verdict +
incident archive) > evidence ledger (findings + stack + surface).
Dominant object: the aluminium-framed glass field spanning the remaining
viewport width.
Wow moment: cracks spreading from the impact point during the scan and
stopping as a CVE-labeled fracture map; KEV glowing full red.
Thread: the same crack branch continues from the glass field into the
branch glyph on each ledger finding row.

## Seed layout consequence

The impact-glass object changes the layout into an asymmetric full-bleed
field plus an edge archive rail plus a single-surface ledger, not a
1240px center column or a dashboard grid.
Palette source: aluminium {colors.ground}, smoked glass, ledger
{colors.surface}, impact-light red {colors.accent} — the object's
materials, not a security-category palette.
Physical continuity: the same glass field holds the empty, scanning, and
verdict states; the branch glyph continues throughout the ledger in
every section, not a themed hero followed by plain sections.
Real evidence assets: none — no fake CSS visuals; evidence renders as
the user's real scan data (target favicon, mono evidence, branches from
real values).
Section rhythm variation: a dramatic dark glass field, a big-number
verdict rail, ledger finding rows with branch glyphs, a dense stack
table, measured surface rows; density and shape differ per section.

## Material system

Aluminium {colors.ground} surrounding thick-framed smoked glass with
corner screws, a flat {colors.surface} ledger against {colors.ink} ink,
{colors.accent} red emerging only from the impact point, KEV, and the
Scan button. Controls with firm {rounded.input}/{rounded.chip} corners,
no capsules, no stacked cards. Signature move: Dominant Object + The
Breakout — the fracture splits the field and encodes risk. Verdict color
comes only from real results.

## Signature decisions

- The aluminium-framed glass field with corner screws dominates the
  first screen; the Scan form is integrated into the glass's bottom
  frame, not a separate marketing hero.
- A crack branch per finding drawn from data: length proportional to
  CVSS, thickness proportional to EPSS, full red when KEV, a CVE label
  pinned at the branch tip and clickable through to the detail.
- As many concentric stress rings as there are real threat levels,
  surrounding a reticle-locked impact point with the target favicon.
- The empty state is intact glass with etched layer labels;
  unverified renders as a gray branch labeled with the component, never
  claimed safe.
- An edge incident-archive rail with severity bars and a single-surface
  hairline evidence ledger, without large-radius cards.

## Known gaps

- WordPress core/plugin CVE matching was not yet available at prototype
  time (OSV does not cover it); those components rendered with version
  plus evidence and a not-yet-matched label.
- Verified domain-owner mode and monitoring alerts were outside the
  prototype.
- A theoretical DNS-rebinding TOCTOU gap in the page fetcher: validation
  and fetching resolve separately, layered mitigations exist, connection
  pinning does not yet.

## Screenshot critique

Screenshot critique: desktop and mobile heroes in the empty state
(intact glass, stress rings, frame form, test-key strip) and the full
report page compared against EarthquakeLiveMap (observation field taken,
cards refused), OP-1 (aluminium object plus labels taken, marketing
refused), and the owner's physical-object benchmarks (floor plan,
storefront, mahjong, slot demo). Stiff points: the first round's legend
rail and example chips were removed after audit criticism, and layer
labels are now etched into the glass; the empty field is still
dark-dominant. Rebuild/ship decision: ship this round after verifying a
real Danger and unverified report, owner verdict pending.

## Gate report (impact-glass round, 2026-12-30, raw scores)

- design_gate --strict: PASS.
- detector source: 81/100 raw over App.tsx+theme.css, mostly itemized
  false positives (example.com really is the kept example target, form
  htmlFor labels unreadable by the detector, deliberate 10-11px etched
  labels, Tailwind arbitrary values). Inside ship_gate the detector
  measured 11/100.
- ship_gate: FAIL as-is. Passing: design_gate, spec compliance,
  deep_scan render vibe 0 genericness 0, design_check, promise,
  data_realism, taste, clone distance, divergence 1.00, convergence,
  motion_qa, voice, copy_lint, layout grammar, stiffness 1 finding.
  Failing: detector 11>10 hard 1, render_check geometry, deep_scan
  centroid washed, skeleton band, liveness 2, visual fingerprint,
  tidiness — the gate renders a static shell without server actions. The
  scores are not claimed as proof of anti-slop quality; the owner's eye
  verdict is pending.

## Visual-language softening (2026-12-30)

The owner's verdict on the glass-field round: the screwed aluminium
frame, sharp 0px edges, etched uppercase mono labels, segmented test
strip, and Chakra Petch felt stiff. The identity was kept (the
public-surface glass field, crack branches from real CVSS/EPSS/KEV, an
alert mood) and the execution softened: 32px-rounded frosted liquid
glass floating without a frame or screws, fracture branches drawn as
smooth organic curves (Catmull-Rom) with a blurred glow and a breathing
impact halo, field light following the verdict, the form becoming a
floating frosted bar with large rounded input/button, example targets as
compact capsule chips, a calm capsule alert status, rail and ledger as
soft 28px surfaces with layered shadows, sentence-case headings, capsule
status chips, generous spacing. One Archivo type family (tight-tracking
display), mono only for raw data. Animation: cracks flowing over 1.5s,
branch labels appearing in sequence, the verdict rising smoothly, hover
lift; reduced-motion respected. The scan engine, data, and report
contents did not change.

Softening-round gate: design_gate --strict PASS (14 archived reference
screenshots). The score is not claimed as proof of non-stiffness; the
owner's eye verdict is pending.

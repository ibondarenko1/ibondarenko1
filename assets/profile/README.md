# Profile visual assets

The profile header and metric cards follow the visual language of [ibondarenko.com](https://ibondarenko.com/): near-black ink, warm paper, pale cyan, editorial serif type, mono labels, and straight hairline frames.

## Assets

- `header-v1.png`: ImageGen banner created on 2026-12-02. It contains stable identity and subject-area text, with a generated industrial scene. It does not depict a particular research target or contain research statistics.
- `metric-cves.svg`, `metric-prs.svg`, `metric-cisa.svg`: deterministic SVG cards generated from `data/profile_badges.json`. Each README image links to its corresponding public evidence index.

The public-source refresh runs daily and calls `scripts/update_readme.py`, which regenerates the cards together with the README and research index. No metrics are edited in the images by hand. Source freshness and failures remain visible through the README's update link.

To regenerate after a registry change:

```sh
python3 scripts/update_readme.py
```

The validation workflow checks that committed SVGs match the registry. The update workflow commits SVG changes with the updated public records.

## Palette

| Token | Value |
| --- | --- |
| Ink | `#050506` |
| Paper | `#ECE7DE` |
| Accent | `#7FD6E2` |
| Hairline | Paper at 14% opacity |

Metric cards use a local serif fallback and monospace labels without external font requests or scripts. Images have descriptive alternate text; full evidence remains ordinary Markdown.

## Banner generation prompt

Use case: ads-marketing. Asset type: production-ready ultra-wide GitHub profile header banner, landscape 3:1 aspect ratio, target 3072 by 1024. Create a finished tasteful editorial banner for the independent security researcher Ievgen Bondarenko, matching his existing ibondarenko.com website brand. Palette: near-black ink #050506, warm off-white paper #ECE7DE, very restrained pale cyan #7FD6E2. Composition: the left 65 percent is spacious near-black negative space holding impeccably readable typography. On the right 35 percent, a cinematic black-and-white photographic silhouette of electrical substation insulators and industrial infrastructure fades smoothly into black. Extremely subtle film grain and sparse fine technical grid lines, no clutter. Typography: elegant tall editorial serif resembling Instrument Serif for the large name, precise compact IBM Plex Mono-like uppercase supporting labels. Top left small brand mark exactly '>_IB' with a tiny pale cyan dot. Main large title exactly 'Ievgen Bondarenko'. Directly below, clearly readable subtitle exactly 'INDEPENDENT SECURITY RESEARCHER'. Bottom left small label exactly 'INDUSTRIAL SYSTEMS / AI INFRASTRUCTURE / OPEN SOURCE'. Bottom right small text exactly 'ibondarenko.com'. Delicate hairline corner framing, straight edges, generous margins. Mature, understated, technically credible design, like an engineering research publication. Make the letters crisp and accurate at small rendered widths. Only the five specified text elements plus brand mark, no other text. No numeric statistics, no dates, no invented awards, no logos of vendors, no people, no hooded hackers, no locks, no glowing brain, no neon gradients, no rounded dashboard cards, no watermark. The banner will sit directly above separately generated live metric cards, so do not draw any metric panels or counters in this image.


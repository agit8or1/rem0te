// Heading ids for the in-app docs (0.236.1, §232, roadmap
// docs.anchor-slug-parity).
//
// The bundle (scripts/gen-docs-bundle.mjs) gives every heading GitHub's
// anchor, made by the very functions scripts/check-markdown-links.mjs checks
// every markdown anchor with: github-slugger's base slug (lowercase,
// punctuation dropped, each space a hyphen, no length cap) and its repeat rule
// (a second "Setup" is setup-1, a third setup-2, and a heading that already
// slugs to setup-1 moves on). So `page.md#anchor` means the same heading on
// GitHub and at /docs/page#anchor, and one check covers both renderers.
//
// Until 0.236.1 the bundle had a slugify of its own that collapsed whitespace
// runs, cut at 80 characters and numbered repeats -2, -3: 83 of the 1394
// bundled headings had a different id in the app than on GitHub, and two
// in-doc links (troubleshooting.md, security-reports.md) went nowhere in the
// app.
import { headingText, slugBase, slugger } from '../../../../scripts/check-markdown-links.mjs';

/**
 * A page's id maker: call it with each heading's raw markdown, in document
 * order. A heading with no letters or digits slugs to '' on GitHub (an anchor
 * nobody can link); here it gets 'section' so the contents list has a target.
 */
export function headingIds() {
  const next = slugger();
  return (rawHeading) => next(headingText(rawHeading)) || 'section';
}

/** GitHub's base slug of one heading's markdown, before repeat numbering. */
export const headingSlug = (rawHeading) => slugBase(headingText(rawHeading));

/** The heading ids in rendered bundle HTML, in order. */
export const renderedHeadingIds = (html) => [...html.matchAll(/<h[1-6] id="([^"]*)"/g)].map((m) => m[1]);

/** Every id and name attribute in rendered bundle HTML (headings and explicit anchors). */
export const renderedAnchors = (html) => new Set([...html.matchAll(/\s(?:id|name)="([^"]*)"/g)].map((m) => m[1]));

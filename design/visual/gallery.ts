// C5 (2026-12-30): evidence screenshots under docs/screenshots/ are written
// ONLY when STUDGE_UPDATE_GALLERY=1 is set explicitly — a normal test run
// must never rewrite tracked pictures. Regenerate the gallery with:
//   STUDGE_UPDATE_GALLERY=1 pnpm --filter @studge/design playwright
// The toHaveScreenshot regression snapshots are unaffected: they update only
// with the explicit --update-snapshots flag.
export const updateGallery = process.env.STUDGE_UPDATE_GALLERY === "1";

// Merges manifest.base.json with a browser-specific manifest.
// Permissions arrays are unioned (a browser-specific manifest may add
// permissions without replacing the base set) and then filtered by the
// browser-specific `permissionsRemove` list — C8 (2027-01-02): Firefox
// only WARNS about the "commands" permission (proven on real Firefox
// 162: "Warning processing permissions: Value \"commands\" must either
// be one of ..." — the extension still loads), so the Firefox manifest
// drops it while keeping the top-level "commands" key that registers
// the fill-best-match shortcut. Chrome keeps the permission (its
// manifest is unchanged).
export function mergeManifests(base, specific) {
  const remove = new Set(specific.permissionsRemove ?? []);
  const manifest = {
    ...base,
    ...specific,
    permissions: [...new Set([...(base.permissions ?? []), ...(specific.permissions ?? [])])].filter(
      (p) => !remove.has(p),
    ),
  };
  delete manifest.permissionsRemove;
  return manifest;
}

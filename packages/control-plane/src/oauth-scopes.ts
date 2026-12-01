const SUPPORTED_SCOPES = new Set([ // ownmesh.admin: requestable, never advertised (opt-in, #365)
  "ownmesh.read", "ownmesh.write", "ownmesh.exec", "ownmesh.session", "ownmesh.device", "ownmesh.admin", "offline_access",
]);

/** Validate before storing or attaching the stable, deduplicated scope string. */
export function validScope(scope: string): string | null {
  const values = [...new Set(scope.split(/\s+/).filter(Boolean))];
  if (!values.length || !values.every((value) => SUPPORTED_SCOPES.has(value))) return null;
  const normalized = values.join(" ");
  return new TextEncoder().encode(normalized).byteLength <= 256 ? normalized : null;
}

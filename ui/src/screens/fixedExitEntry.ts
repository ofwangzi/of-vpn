/** Short description of the configured fixed exit target (node tag or proxy server), for display only. */
export function fixedExitLabel(cfg: { exitKind?: string; exitNode?: string | null; protocol?: string; server?: string; port?: number } | null, fallback: string): string {
  if (!cfg) return fallback;
  if (cfg.exitKind === 'node') return cfg.exitNode?.trim() || fallback;
  const server = cfg.server?.trim();
  if (!server) return fallback;
  const proto = cfg.protocol === 'http' ? 'HTTP' : 'SOCKS5';
  return `${proto} ${server}${cfg.port ? `:${cfg.port}` : ''}`;
}

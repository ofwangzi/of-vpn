/**
 * 提取行内线路副标题：当线路名称以所属城市名开头时，去掉重复的城市前缀（如「洛杉矶」+「洛杉矶 REALITY」→「REALITY」）；
 * 若传入了已在同行协议标签中展示的 proto，则当副标题与协议完全一致时返回空串，避免重复文本噪音。
 */
export function lineTail(city: string, name: string, proto?: string): string {
  if (!name) return '';
  const tail = city && city !== '—' && name.startsWith(city) ? name.slice(city.length).trim() : name;
  if (proto && tail.toLowerCase() === proto.trim().toLowerCase()) return '';
  return tail;
}

/** A URL import defaults to its hostname. Drop a long generated subdomain on
 * the small Home chip only, keeping user labels and short names like sub.*. */
export function quickSourceLabel(name: string, maskedUrl: string | null): string {
  if (!maskedUrl) return name;
  try {
    const host = new URL(maskedUrl).hostname;
    if (host !== name) return name;
    const [first, ...rest] = host.split('.');
    return first.length >= 10 && rest.length >= 2 ? rest.join('.') : name;
  } catch {
    return name;
  }
}

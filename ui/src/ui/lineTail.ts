/**
 * 提取行内线路副标题：当线路名称以所属城市名开头时，去掉重复的城市前缀（如「洛杉矶」+「洛杉矶 REALITY」→「REALITY」）。
 */
export function lineTail(city: string, name: string): string {
  if (!name) return '';
  if (city && city !== '—' && name.startsWith(city)) return name.slice(city.length).trim();
  return name;
}

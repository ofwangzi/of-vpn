/** 同一份内容只导入一次：进行中或已成功的导入直接复用，失败后才允许重来。后端不去重，重复调用会多出一份订阅。 */
export function importOnce<T>(cache: Map<string, Promise<T>>, key: string, run: () => Promise<T>): Promise<T> {
  const known = cache.get(key);
  if (known) return known;
  const p = run();
  cache.set(key, p);
  p.catch(() => { if (cache.get(key) === p) cache.delete(key); });
  return p;
}

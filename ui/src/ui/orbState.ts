import { useEffect, useRef, useState } from 'react';
import { useApp, type Conn, type TestState } from '../store';

export type OrbState = 'off' | 'connecting' | 'on' | 'testing' | 'down';

export const ORB: Record<OrbState, { colors: [string, string, string]; speed: number; hover: boolean; intensity: number; label: string }> = {
  off: { colors: ['#9AA6BC', '#6B7A94', '#2E3647'], speed: 0.45, hover: false, intensity: 0.6, label: '未连接' },
  connecting: { colors: ['#8B6CFF', '#4C8DFF', '#2A1F8F'], speed: 1.8, hover: true, intensity: 1.2, label: '连接中' },
  on: { colors: ['#3FE0B0', '#38C6EA', '#0E5E5A'], speed: 0.75, hover: false, intensity: 0.8, label: '已连接' },
  testing: { colors: ['#45E3C0', '#5AA8FF', '#14506B'], speed: 2.4, hover: true, intensity: 1.5, label: '测速中' },
  down: { colors: ['#FF6474', '#E8455A', '#5A0F1A'], speed: 0.6, hover: false, intensity: 0.7, label: '已断开' },
};

export function orbStateOf(conn: Conn, test: TestState): OrbState {
  if (conn === 'on' && test === 'running') return 'testing';
  return conn;
}

/** 助理气泡：状态变化时冒出一句话，几秒后淡出。 */
export function useOrbSpeech() {
  const { conn, node, test, ready } = useApp();
  const [msg, setMsg] = useState<{ text: string; tone: 'ok' | 'bad' | 'muted'; id: number } | null>(null);
  const prev = useRef({ conn, nodeId: node.id, test });
  const id = useRef(0);
  const seen = useRef(false);
  useEffect(() => {
    const p = prev.current;
    if (!ready || !seen.current) { prev.current = { conn, nodeId: node.id, test }; seen.current = ready; return; }
    let next: { text: string; tone: 'ok' | 'bad' | 'muted' } | null = null;
    if (conn !== p.conn) {
      if (conn === 'connecting') next = { text: '正在建立连接…', tone: 'muted' };
      if (conn === 'on') next = { text: `已连接 ${node.city}${node.ms != null ? `，延迟 ${node.ms} ms` : ''}`, tone: 'ok' };
      if (conn === 'off') next = { text: '已断开连接', tone: 'muted' };
    } else if (node.id !== p.nodeId && conn === 'on') {
      next = { text: `已切换到 ${node.city}${node.ms != null ? `，延迟 ${node.ms} ms` : ''}`, tone: 'ok' };
    } else if (test !== p.test) {
      if (test === 'running') next = { text: '正在优选连接地址…', tone: 'muted' };
      if (test === 'done') next = { text: '优选结果已更新', tone: 'ok' };
    }
    prev.current = { conn, nodeId: node.id, test };
    if (conn === 'down' || !next) return;
    const my = ++id.current;
    const f = requestAnimationFrame(() => setMsg({ ...next, id: my }));
    const h = setTimeout(() => setMsg(m => (m && m.id === my ? null : m)), 4000);
    return () => { cancelAnimationFrame(f); clearTimeout(h); };
  }, [conn, node, test, ready]);
  return conn === 'down' ? null : msg;
}

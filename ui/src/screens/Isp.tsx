import { useEffect, useRef, useState } from 'react';
import { IS_MOCK } from '../backend';
import { StyleSwitch } from '../ui/fluent';
import { useApp } from '../store';
import { ILock } from '../ui/icons';
import { DOWN_COPY } from '../copy';
import { DownBanner, Tip } from '../ui/shared';
import { Panel, Row } from '../ui/Win';
import RubberSegment from '../components/rb/RubberSegment/RubberSegment';
import { decideIspToggle, ispFormValid } from './ispForm';

function Field({ label, value, onChange, placeholder, type = 'text', mono = false, w = '' }: { label: string; value: string; onChange: (v: string) => void; placeholder?: string; type?: string; mono?: boolean; w?: string }) {
  return (
    <label className={`flex flex-col gap-1.5 ${w}`}>
      <span className="text-[12px] text-[var(--muted)]">{label}</span>
      <input type={type} value={value} onChange={e => onChange(e.target.value)} placeholder={placeholder} autoComplete="off" spellCheck={false}
        className={`fld h-9 px-3 text-[14px] text-[var(--text)] outline-none placeholder:text-[var(--muted)] placeholder:opacity-70 ${mono ? 'mono tnum' : ''}`} />
    </label>
  );
}

export default function Isp() {
  const { rCtrl, t, isp, ispFail, conn, ispCfg, ispHasPassword, saveIsp, toast, sources, setPage } = useApp();
  const hasOwn = sources.some(s => s.own);
  const [proto, setProto] = useState(ispCfg?.protocol === 'http' ? 'HTTP' : 'SOCKS5');
  const [server, setServer] = useState(ispCfg?.server ?? '');
  const [port, setPort] = useState(String(ispCfg?.port ?? 1080));
  const [user, setUser] = useState(ispCfg?.username ?? '');
  const [pw, setPw] = useState('');
  const [saving, setSaving] = useState(false);
  // load once the backend state arrives (form stays editable afterwards)
  const loaded = useRef(false);
  useEffect(() => {
    if (!ispCfg || loaded.current) return;
    loaded.current = true;
    setProto(ispCfg.protocol === 'http' ? 'HTTP' : 'SOCKS5'); setServer(ispCfg.server); setPort(String(ispCfg.port)); setUser(ispCfg.username);
  }, [ispCfg]);
  const portN = Number(port);
  const form = { proto, server, port, user };
  const valid = ispFormValid(form);
  // The form stays editable while the switch is off (otherwise a fresh install can never fill it in
  // and the switch can never turn on). Turning on saves what is in the form right now.
  const toggle = async (v: boolean) => {
    const d = decideIspToggle(v, form, hasOwn, ispCfg);
    if (d.kind === 'none') return;
    if (d.kind === 'warn') { toast({ title: d.title, description: d.description, tone: 'warn' }); return; }
    // off: saved values, password untouched; on: the form (and a newly typed password)
    if (!v) { await saveIsp(d.isp, null); return; }
    if (await saveIsp(d.isp, pw ? pw : null)) setPw('');
  };
  const save = async () => {
    setSaving(true);
    const ok = await saveIsp({ enabled: isp, protocol: proto === 'HTTP' ? 'http' : 'socks', server: server.trim(), port: portN, username: user.trim() }, pw ? pw : null);
    setSaving(false);
    if (ok) { setPw(''); toast({ title: '固定出口已保存', description: isp && conn === 'on' ? '已重新应用，正在检查网站看到的 IP' : '下次连接时生效', tone: 'ok' }); }
  };
  return (
    <div className="relative flex min-h-[620px] flex-col gap-4">
      {/* 静态点阵（CSS radial-gradient，代替 Dot Grid 的 WebGL/Canvas 版本） */}
      <div aria-hidden="true" className="pointer-events-none absolute inset-x-0 bottom-0 h-[220px] opacity-[0.55]"
        style={{
          backgroundImage: `radial-gradient(${t.text === '#F3F0E8' ? '#3A3C44' : '#C9C3B6'} 1.1px, transparent 1.3px)`,
          backgroundSize: '22px 22px',
          maskImage: 'linear-gradient(to bottom, transparent, #000 60%)', WebkitMaskImage: 'linear-gradient(to bottom, transparent, #000 60%)',
        }} />
      <div className="relative flex h-9 items-center justify-between">
        <h1 className="page-title">固定出口（高级）</h1>
        <button type="button" onClick={() => setPage('settings')} className="text-[12px] text-[var(--muted)] hover:text-[var(--text)]">返回设置</button>
      </div>
      {conn === 'down' && <DownBanner />}

      <Panel className="relative">
        <Row label={<Tip content={isp ? DOWN_COPY : '关掉时，网站看到的是线路自己的地址。可以先填好下面的地址和端口再打开。'}><span>启用固定出口</span></Tip>}>
          <StyleSwitch checked={isp} onChange={toggle} label="启用固定出口" />
        </Row>
        <Row label={<Tip content="只接在你自己的线路后面"><span>作用范围</span></Tip>}><span className="text-[12px] text-[var(--muted)]">仅自己的订阅</span></Row>
      </Panel>

      <Panel className="relative" title="手动配置">
        <div className="flex flex-col gap-3">
          <div className="flex items-center gap-3">
            <span className="text-[12px] text-[var(--muted)]">协议</span>
            <RubberSegment items={['SOCKS5', 'HTTP']} value={proto} onChange={setProto} size="sm" radius={rCtrl} inset={3} stretch={80} squash={3} glide={75}
              trackColor={t.track} thumbColor={t.elevated} textColor={t.muted} activeTextColor={t.text} aria-label="协议" />
          </div>
          <div className="grid grid-cols-[1fr_120px] gap-3">
            <Field label="地址" value={server} onChange={setServer} placeholder="IP 或域名" mono />
            <Field label="端口" value={port} onChange={v => setPort(v.replace(/\D/g, '').slice(0, 5))} mono />
          </div>
          <div className="grid grid-cols-2 gap-3">
            <Field label="用户名" value={user} onChange={setUser} />
            <Field label="密码" type="password" value={pw} onChange={setPw} placeholder={ispHasPassword ? '已保存（留空不修改）' : ''} />
          </div>
          <div className="flex items-center gap-2 rounded-[var(--r-card)] bg-[var(--sel)] px-3 py-2 text-[12px] text-[var(--muted)]">
            <ILock />
            <span>用户名和密码保存在 Windows 凭据管理器，不写入配置文件或日志。</span>
          </div>
          <div className="flex items-center gap-2">
            <button type="button" onClick={save} disabled={!valid || saving} className="btn-accent h-8 disabled:opacity-40">{saving ? '保存中…' : '保存并测试'}</button>
            {IS_MOCK && <button type="button" onClick={ispFail}
              className="btn h-8 text-[var(--muted)]">演示：模拟出口失败</button>}
          </div>
        </div>
      </Panel>
    </div>
  );
}

import { useEffect, useRef, useState } from 'react';
import { IS_MOCK } from '../backend';
import { StyleSwitch } from '../ui/fluent';
import { useApp } from '../store';
import { ILock } from '../ui/icons';
import { DownBanner, SubPageHeader } from '../ui/shared';
import { SegmentedControl } from '../ui/kit';
import { Panel, Row } from '../ui/Win';
import { decideIspToggle, ispFormValid } from './ispForm';

function Field({ label, value, onChange, placeholder, type = 'text', mono = false, w = '' }: { label: string; value: string; onChange: (v: string) => void; placeholder?: string; type?: string; mono?: boolean; w?: string }) {
  return (
    <label className={`flex flex-col gap-1.5 ${w}`}>
      <span className="text-[length:var(--fs-caption)] text-[var(--muted)]">{label}</span>
      <input type={type} value={value} onChange={e => onChange(e.target.value)} placeholder={placeholder} autoComplete="off" spellCheck={false}
        className={`fld h-[34px] px-3 text-[length:var(--fs-body)] text-[var(--text)] outline-none placeholder:text-[var(--muted)] placeholder:opacity-70 ${mono ? 'mono tnum' : ''}`} />
    </label>
  );
}

export default function Isp({ embedded = false }: { embedded?: boolean } = {}) {
  const { isp, ispFail, conn, ispCfg, ispHasPassword, saveIsp, toast, sources, setPage } = useApp();
  const hasOwn = sources.some(s => s.own);
  const [proto, setProto] = useState<'SOCKS5' | 'HTTP'>(ispCfg?.protocol === 'http' ? 'HTTP' : 'SOCKS5');
  const [server, setServer] = useState(ispCfg?.server ?? '');
  const [port, setPort] = useState(String(ispCfg?.port ?? 1080));
  const [user, setUser] = useState(ispCfg?.username ?? '');
  const [pw, setPw] = useState('');
  const [saving, setSaving] = useState(false);
  const loaded = useRef(false);
  useEffect(() => {
    if (!ispCfg || loaded.current) return;
    loaded.current = true;
    setProto(ispCfg.protocol === 'http' ? 'HTTP' : 'SOCKS5'); setServer(ispCfg.server); setPort(String(ispCfg.port)); setUser(ispCfg.username);
  }, [ispCfg]);
  const portN = Number(port);
  const form = { proto, server, port, user };
  const valid = ispFormValid(form);
  const toggle = async (v: boolean) => {
    const d = decideIspToggle(v, form, hasOwn, ispCfg);
    if (d.kind === 'none') return;
    if (d.kind === 'warn') { toast({ title: d.title, description: d.description, tone: 'warn' }); return; }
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
    <div className="flex flex-col gap-[var(--sp-4)] pb-4">
      {!embedded && <SubPageHeader title="固定出口" backLabel="分流" onBack={() => setPage('network')} />}
      {conn === 'down' && <DownBanner />}

      <Panel>
        <Row label="启用固定出口" hint={isp ? '当前所有代理流量经固定出口转发；断线时不会回落直连。' : '开启前请先在下方填好服务器地址与端口。'}>
          <StyleSwitch checked={isp} onChange={toggle} label="启用固定出口" />
        </Row>
        <Row label="作用范围" hint="只串接在你自己的自建线路之后，不影响第三方订阅">
          <span className="tag">仅自建 VPS</span>
        </Row>
      </Panel>

      <Panel title="出口服务器配置">
        <div className="flex flex-col gap-3">
          <div className="flex items-center justify-between gap-3">
            <span className="text-[length:var(--fs-body)] font-medium">协议</span>
            <SegmentedControl<'SOCKS5' | 'HTTP'> label="固定出口协议" value={proto} onChange={setProto}
              items={[{ value: 'SOCKS5', label: 'SOCKS5' }, { value: 'HTTP', label: 'HTTP' }]} />
          </div>
          <div className="grid grid-cols-[1fr_120px] gap-3">
            <Field label="地址" value={server} onChange={setServer} placeholder="IP 或域名" mono />
            <Field label="端口" value={port} onChange={v => setPort(v.replace(/\D/g, '').slice(0, 5))} mono />
          </div>
          <div className="grid grid-cols-2 gap-3">
            <Field label="用户名" value={user} onChange={setUser} />
            <Field label="密码" type="password" value={pw} onChange={setPw} placeholder={ispHasPassword ? '已保存（留空不修改）' : ''} />
          </div>
          <div className="flex items-center gap-2 rounded-[var(--r-ctrl)] bg-[var(--bg)] px-3 py-2 text-[length:var(--fs-caption)] text-[var(--muted)]">
            <ILock />
            <span>用户名和密码保存在 Windows 凭据管理器，不写入配置文件或日志。</span>
          </div>
          <div className="flex items-center gap-2.5 pt-1">
            <button type="button" onClick={save} disabled={!valid || saving} className="btn-accent disabled:opacity-40">{saving ? '保存中…' : '保存并应用'}</button>
            <span className="text-[length:var(--fs-caption)] text-[var(--muted)]">应用后会复测出口 IP</span>
            {IS_MOCK && <button type="button" onClick={ispFail} className="btn ml-auto text-[var(--muted)]">演示：模拟出口失败</button>}
          </div>
        </div>
      </Panel>
    </div>
  );
}

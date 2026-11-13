import { useState } from 'react';
import SquishSwitch from '../components/rb/SquishSwitch/SquishSwitch';
import { useApp } from '../store';
import { ILock } from '../ui/icons';
import { DownBanner } from '../ui/shared';
import { Panel, Row } from '../ui/Win';
import RubberSegment from '../components/rb/RubberSegment/RubberSegment';

function Field({ label, value, placeholder, type = 'text', mono = false, w = '' }: { label: string; value?: string; placeholder?: string; type?: string; mono?: boolean; w?: string }) {
  return (
    <label className={`flex flex-col gap-1.5 ${w}`}>
      <span className="text-[12px] text-[var(--muted)]">{label}</span>
      <input type={type} defaultValue={value} placeholder={placeholder}
        className={`h-9 rounded-lg border border-[var(--line2)] bg-[var(--bg)] px-3 text-[13px] text-[var(--text)] outline-none placeholder:text-[var(--muted)] placeholder:opacity-70 focus:border-[var(--text)] ${mono ? 'mono tnum' : ''}`} />
    </label>
  );
}

export default function Isp() {
  const { t, isp, setIsp, ispFail, conn } = useApp();
  const [proto, setProto] = useState('SOCKS5');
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
        <h1 className="text-[15px] font-semibold">ISP 出口</h1>
        <span className="text-[12px] text-[var(--muted)]">流量经代理节点后，再从指定 ISP 出口离开</span>
      </div>
      {conn === 'down' && <DownBanner />}

      <Panel className="relative">
        <Row label="启用 ISP 出口" hint={isp ? '已启用：出口失败会立即断开并通知，不会回落直连或节点出口。' : '关闭时使用节点自身出口。'}>
          <SquishSwitch checked={isp} onChange={setIsp} width={44} height={24} radius={12} speed={60} stretch={28} hoverScale={1.03}
            colorDuration={240} trackColor={t.track} trackOnColor={t.trackOn} thumbColor={t.elevated} thumbOnColor={t.bg} ariaLabel="启用 ISP 出口" />
        </Row>
        <Row label="作用范围" hint="只接在自己的订阅节点后面。第三方订阅没有这个选项，ISP 账号不会经过别人的服务器。"><span className="text-[12px] text-[var(--muted)]">仅自己的订阅</span></Row>
      </Panel>

      <Panel className={`relative transition-opacity duration-200 ${isp ? '' : 'opacity-55'}`} title="手动配置">
        <fieldset disabled={!isp} className="flex flex-col gap-3">
          <div className="flex items-center gap-3">
            <span className="text-[12px] text-[var(--muted)]">协议</span>
            <RubberSegment items={['SOCKS5', 'HTTP']} value={proto} onChange={setProto} size="sm" radius={9} inset={3} stretch={80} squash={3} glide={75}
              trackColor={t.track} thumbColor={t.elevated} textColor={t.muted} activeTextColor={t.text} disabled={!isp} aria-label="协议" />
          </div>
          <div className="grid grid-cols-[1fr_120px] gap-3">
            <Field label="地址" value="203.0.113.10" mono />
            <Field label="端口" value="1080" mono />
          </div>
          <div className="grid grid-cols-2 gap-3">
            <Field label="用户名" value="demo-user" />
            <Field label="密码" type="password" value="not-a-real-password" />
          </div>
          <div className="flex items-center gap-2 rounded-lg bg-[var(--sel)] px-3 py-2 text-[12px] text-[var(--muted)]">
            <ILock />
            <span>用户名和密码保存在 Windows 凭据管理器，不写入配置文件或日志。</span>
          </div>
          <div className="flex items-center gap-2">
            <button type="button" className="h-8 rounded-[10px] bg-[var(--text)] px-4 text-[12.5px] font-medium text-[var(--bg)] hover:opacity-90">保存并测试</button>
            <button type="button" onClick={ispFail}
              className="h-8 rounded-[10px] border border-[var(--line2)] px-3 text-[12.5px] text-[var(--muted)] hover:bg-[var(--hover)]">演示：模拟出口失败</button>
          </div>
        </fieldset>
      </Panel>
    </div>
  );
}

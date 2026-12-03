import { useEffect, useState } from 'react';
import Grainient from '../components/rb/Grainient/Grainient';
import Stepper, { Step } from '../components/rb/Stepper/Stepper';
import { DOWN_COPY, userMsg } from '../copy';
import { demo, type Preview } from '../backend';
import { useApp } from '../store';
import { OrbStatic } from '../ui/OfOrb';
import { WinFrame } from '../ui/Win';
import { Check } from './Nodes';
import { BackupPanel } from './Backup';
import { FIRST_CONNECT_NOTE } from './trafficModel';

export default function Onboarding() {
  const { mode, t, setView, setPage, previewImport, importSource, rCard } = useApp();
  const q = new URLSearchParams(location.search);
  const [step, setStep] = useState(Number(q.get('step') || 1));
  const [input, setInput] = useState(demo ? 'https://sub.example.invalid/s/ofv_DEMO7K2mxQ4pTokenNotReal_9' : '');
  const isUrl = /^https:\/\/\S+$/.test(input.trim());
  const [own, setOwn] = useState(false);
  const asOwn = own && isUrl;
  const [pv, setPv] = useState<Preview | null>(null);
  const [res, setRes] = useState<Preview | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [nonce, setNonce] = useState(0);
  // step 2: check (fetch once + real parser); step 3: import. nonce = 重试入口
  useEffect(() => {
    let dead = false;
    const f = requestAnimationFrame(() => {
      if (dead) return;
      setErr(null);
      if (step === 2) {
        setPv(null);
        setBusy(true);
        previewImport(input.trim(), asOwn)
          .then(p => { if (!dead) { setPv(p); if (p.error) setErr(p.error); } }, e => { if (!dead) setErr(userMsg(e)); })
          .finally(() => { if (!dead) setBusy(false); });
      }
      if (step === 3 && !res) {
        setBusy(true);
        importSource(input.trim(), asOwn)
          .then(r => { if (!dead) setRes(r); }, e => { if (!dead) setErr(userMsg(e)); })
          .finally(() => { if (!dead) setBusy(false); });
      }
    });
    return () => { dead = true; cancelAnimationFrame(f); };
  }, [step, nonce]); // eslint-disable-line react-hooks/exhaustive-deps
  const masked = (() => { try { const u = new URL(input.trim()); return `${u.protocol}//${u.host}/••••••••`; } catch { return input.trim() ? '粘贴的线路内容' : ''; } })();
  const nextDisabled = (step === 1 && !input.trim()) || (step === 2 && (busy || !!err || !pv || pv.ok === 0)) || (step === 3 && (busy || !res));
  const light = mode === 'light';
  return (
    <WinFrame>
      <div className="absolute inset-0">
        {/* Grainient 只在首次引导出现，离开即卸载 */}
        <Grainient lightMode={light} type="radial"
          colors={light ? ['#F7F4EC', '#EDE6D8', '#D9CDB8', '#AEB4D6', '#EBDDB0'] : ['#16171C', '#1C1E26', '#242838', '#2E3458', '#4A4430']}
          speed={0.35} flow={0.5} softness={1} silk={0.4} grainAmount={0.05} grainSize={1.1} interactive={false} clickSwirl={false} intro />
      </div>
      <div className="relative z-10 flex h-full flex-col items-center justify-center gap-5">
        <div className="flex flex-col items-center gap-1.5">
          <OrbStatic size={40} mode={mode} state="on" />
          <div className="display-title">ofVPN</div>
          <div className="text-[12px] text-[var(--muted)]">A space for what if.</div>
        </div>
        <Stepper initialStep={step} onStepChange={setStep} onFinalStepCompleted={() => { setPage('home'); setView('main'); }}
          theme={mode} indicator="numbers" orientation="horizontal" transition="fade" linear showFooter radius={rCard} frame
          accentColor={t.text} width={460} backButtonText="上一步" nextButtonText="下一步" completeButtonText="开始使用"
          nextButtonProps={{ disabled: nextDisabled, style: nextDisabled ? { opacity: 0.4, pointerEvents: 'none' } : undefined }}>
          <Step title="粘贴订阅">
            <div className="flex flex-col gap-2 pb-1">
              <div className="text-[20px] font-semibold">粘贴订阅地址</div>
              <div className="text-[12.5px] leading-relaxed text-[var(--muted)]">自己的订阅，或别人的订阅地址、分享链接、Clash YAML 都可以。识别到剪贴板里的链接会先问你，不会自动导入。</div>
              <textarea value={input} onChange={e => { setInput(e.target.value); setRes(null); }} spellCheck={false} rows={2} placeholder="https://… 或 vmess://… 或 proxies:"
                className="fld mono scroll-thin min-h-9 resize-none px-3 py-2 text-[14px] text-[var(--text)] outline-none" />
              {isUrl && <Check label="这是我自己的 ofVPN / 自建 VPS 订阅（支持多个）" checked={own} onChange={setOwn} />}
              <div className="text-[11.5px] leading-relaxed text-[var(--muted)]">第三方订阅只导入节点，且默认需连接后在线测速验证真实可用性（区分未测、超时与可用）。{DOWN_COPY}</div>
            </div>
          </Step>
          <Step title="核对订阅">
            <div className="flex flex-col gap-2 pb-1">
              <div className="text-[20px] font-semibold">核对订阅链接</div>
              <div className="text-[12.5px] leading-relaxed text-[var(--muted)]">订阅链接只保存在这台电脑上，用来拉取线路，不会上传到任何地方。</div>
              <div className="flex h-9 items-center gap-3 rounded-[var(--r-ctrl)] border border-[var(--line2)] bg-[var(--bg)] px-3">
                <span className="mono min-w-0 flex-1 truncate text-[12.5px]">{masked}</span>
                <span className="shrink-0 text-[12px] text-[var(--muted)]">{busy ? '正在拉取…' : err ? '' : pv ? `${pv.ok} 条线路` : ''}</span>
              </div>
              {err && <div className="text-[12px] text-[var(--bad)]">{err}</div>}
              {err && !busy && <button type="button" className="btn h-7 self-start text-[12px]"
                onClick={() => { setPv(null); setNonce(n => n + 1); }}>重试</button>}
            </div>
          </Step>
          <Step title="完成导入">
            <div className="flex flex-col gap-2 pb-1">
              <div className="text-[20px] font-semibold">{busy ? '正在导入…' : res ? `已导入 ${res.ok} 条线路` : '导入失败'}</div>
              {res && <div className="text-[12.5px] leading-relaxed text-[var(--muted)]">
                {res.skipped.length > 0 && `有 ${res.skipped.length} 条线路这次用不了，已略过`}
                {res.insecure > 0 && `${res.skipped.length ? '。' : ''}${res.insecure} 条不安全的线路默认略过`}
              </div>}
              {err && <div className="text-[12px] text-[var(--bad)]">{err}</div>}
              {err && !busy && !res && <button type="button" className="btn h-7 self-start text-[12px]"
                onClick={() => { setRes(null); setNonce(n => n + 1); }}>重试导入</button>}
              {res && <div data-testid="first-connect-note" className="mt-1 flex flex-col gap-1.5 rounded-[var(--r-ctrl)] border border-[var(--line2)] bg-[var(--bg)] px-3 py-2 text-[12px] leading-relaxed text-[var(--muted)]">
                <div className="font-semibold text-[var(--text)]">第一次连接前</div>
                {FIRST_CONNECT_NOTE.map(t => <div key={t}>{t}</div>)}
              </div>}
            </div>
          </Step>
        </Stepper>
        <div className="flex w-[460px] flex-col gap-3">
          <BackupPanel importOnly onDone={() => { setPage('home'); setView('main'); }} />
          <button type="button" onClick={() => { setPage('home'); setView('main'); }}
            className="self-center text-[12px] text-[var(--muted)] underline-offset-2 hover:text-[var(--text)] hover:underline">
            跳过，先进主界面（订阅稍后在设置里添加）
          </button>
        </div>
      </div>
    </WinFrame>
  );
}

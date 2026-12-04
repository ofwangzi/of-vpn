import { useEffect, useRef, useState } from 'react';
import Stepper, { Step } from '../components/rb/Stepper/Stepper';
import { DOWN_COPY, userMsg } from '../copy';
import { demo, type Preview, type UiStyle } from '../backend';
import { useApp } from '../store';
import { OrbStatic } from '../ui/OfOrb';
import { WinFrame } from '../ui/Win';
import { Check } from './Nodes';
import { BackupPanel } from './Backup';
import { FIRST_CONNECT_NOTE } from './trafficModel';

const skip = () => { try { localStorage.setItem('ofvpn.onboard.skipped', '1'); } catch { /* private mode */ } };

/** 迷你外观预览卡片：第 3 步提供 Apple 风格 / Windows 11 实时二选一预览，不增加额外步骤。 */
function StyleChoiceCard({ value, active, title, desc, onPick }: {
  value: UiStyle; active: boolean; title: string; desc: string; onPick: () => void;
}) {
  const isApple = value === 'classic';
  return (
    <button type="button" onClick={onPick} aria-pressed={active} data-testid={`onboard-style-${isApple ? 'apple' : 'win11'}`}
      className={`flex flex-1 cursor-pointer flex-col gap-2 rounded-[var(--r-card)] border p-2.5 text-left transition-all duration-150 ${
        active
          ? 'border-[var(--accent)] bg-[color-mix(in_srgb,var(--accent)_8%,var(--surface))] shadow-[0_0_0_1px_var(--accent)]'
          : 'border-[var(--line2)] bg-[var(--bg)] hover:border-[color-mix(in_srgb,var(--text)_30%,transparent)]'}`}>
      {/* 迷你桌面窗体示意 */}
      <div className={`relative flex h-[54px] w-full overflow-hidden border border-[var(--line2)] bg-[var(--surface)] ${isApple ? 'rounded-[10px]' : 'rounded-[4px]'}`}>
        <div className="flex w-[30%] flex-col gap-1 border-r border-[var(--line)] bg-[var(--sidebar)] p-1.5">
          <span className="h-1.5 w-6 rounded-full" style={{ background: isApple ? '#0D7E73' : '#0067C0' }} />
          <span className={`relative h-2.5 w-full ${isApple ? 'rounded-[4px] bg-[var(--surface)] shadow-xs' : 'rounded-[2px] bg-[var(--sel)]'}`}>
            {!isApple && <span className="absolute top-0.5 bottom-0.5 left-0 w-[2px] rounded-full bg-[#0067C0]" />}
          </span>
          <span className="h-1.5 w-3/4 rounded-full bg-[var(--line2)]" />
        </div>
        <div className="flex flex-1 flex-col justify-between p-1.5">
          <div className={`flex h-5 items-center justify-between border border-[var(--line)] px-1.5 ${isApple ? 'rounded-[7px] bg-[var(--bg)]' : 'rounded-[3px] bg-[var(--bg)]'}`}>
            <span className="size-2.5 rounded-full" style={{ background: isApple ? '#38CDBB' : '#4CC2FF' }} />
            <span className={`h-2.5 w-6 ${isApple ? 'rounded-full bg-[#0D7E73]' : 'rounded-[2px] bg-[#0067C0]'}`} />
          </div>
          <div className="grid grid-cols-2 gap-1">
            <span className={`h-3 bg-[var(--bg)] ${isApple ? 'rounded-[4px]' : 'rounded-[2px]'}`} />
            <span className={`h-3 bg-[var(--bg)] ${isApple ? 'rounded-[4px]' : 'rounded-[2px]'}`} />
          </div>
        </div>
      </div>
      <div>
        <div className="flex items-center justify-between gap-1">
          <span className="text-[length:var(--fs-body)] font-semibold text-[var(--text)]">{title}</span>
          {active && <span className="text-[length:var(--fs-caption)] font-semibold text-[var(--accent)]">已选</span>}
        </div>
        <p className="mt-0.5 text-[length:var(--fs-caption)] leading-snug text-[var(--muted)]">{desc}</p>
      </div>
    </button>
  );
}

export default function Onboarding() {
  const { mode, t, setView, setPage, previewImport, importSource, rCard, uiStyle, setUiStyle } = useApp();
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
  const [showBackup, setShowBackup] = useState(false);
  const recognized = useRef('');

  useEffect(() => {
    if (step !== 1) return;
    const text = input.trim();
    const key = `${text}|${asOwn}`;
    if (!text) { recognized.current = ''; setPv(null); setErr(null); setBusy(false); return; }
    if (recognized.current === key) return;
    let dead = false;
    setBusy(true);
    const h = setTimeout(() => {
      previewImport(text, asOwn)
        .then(p => { if (!dead) { recognized.current = key; setPv(p); setErr(p.error ?? null); } }, e => { if (!dead) setErr(userMsg(e)); })
        .finally(() => { if (!dead) setBusy(false); });
    }, 350);
    return () => { dead = true; clearTimeout(h); };
  }, [step, input, asOwn, previewImport]);

  useEffect(() => {
    if (step !== 3 || res) return;
    let dead = false;
    setBusy(true);
    importSource(input.trim(), asOwn)
      .then(r => { if (!dead) setRes(r); }, e => { if (!dead) setErr(userMsg(e)); })
      .finally(() => { if (!dead) setBusy(false); });
    return () => { dead = true; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [step, nonce]);

  const masked = (() => { try { const u = new URL(input.trim()); return `${u.protocol}//${u.host}/••••••••`; } catch { return input.trim() ? '粘贴的线路内容' : ''; } })();
  const nextDisabled = (step === 1 && (!input.trim() || busy || !!err || !pv || pv.ok === 0)) || (step === 3 && (busy || !res));
  const dark = mode === 'dark';
  const ambientBg = uiStyle === 'win11'
    ? (dark
      ? 'radial-gradient(640px 420px at 20% 15%, rgba(76,194,255,0.12), transparent 62%), radial-gradient(560px 400px at 82% 85%, rgba(76,194,255,0.08), transparent 60%), var(--bg)'
      : 'radial-gradient(640px 420px at 20% 15%, rgba(0,103,192,0.08), transparent 62%), radial-gradient(560px 400px at 82% 85%, rgba(0,103,192,0.05), transparent 60%), var(--bg)')
    : (dark
      ? 'radial-gradient(680px 460px at 18% 12%, rgba(56,205,187,0.14), transparent 60%), radial-gradient(600px 420px at 84% 86%, rgba(99,140,255,0.10), transparent 62%), var(--bg)'
      : 'radial-gradient(680px 460px at 18% 12%, rgba(13,126,115,0.10), transparent 60%), radial-gradient(600px 420px at 84% 86%, rgba(190,175,145,0.16), transparent 62%), var(--bg)');

  return (
    <WinFrame>
      <div className="relative flex h-full flex-col items-center justify-center gap-[var(--sp-5)] px-4" style={{ background: ambientBg }}>
        <div className="flex flex-col items-center gap-[var(--sp-1)]">
          <OrbStatic size={40} mode={mode} state="on" />
          <div className="display-title">ofVPN</div>
          <div className="text-[length:var(--fs-caption)] text-[var(--muted)]">A space for what if.</div>
        </div>
        <Stepper initialStep={step} onStepChange={setStep} onFinalStepCompleted={() => { setPage('home'); setView('main'); }}
          theme={mode} indicator="numbers" orientation="horizontal" transition="fade" linear showFooter radius={rCard} frame
          accentColor={t.accent} width={480} className="stepper-v7" backButtonText="上一步" nextButtonText="下一步" completeButtonText="开始使用"
          nextButtonProps={{ disabled: nextDisabled, style: nextDisabled ? { opacity: 0.4, pointerEvents: 'none' } : undefined }}>
          <Step title="粘贴订阅">
            <div className="flex flex-col gap-[var(--sp-2)] pb-1">
              <div className="page-title">粘贴订阅地址</div>
              <div className="text-[length:var(--fs-caption)] leading-relaxed text-[var(--muted)]">自己的订阅，或别人的订阅地址、分享链接、Clash YAML 都可以。识别到剪贴板里的链接会先问你，不会自动导入。</div>
              <textarea value={input} onChange={e => { setInput(e.target.value); setRes(null); }} spellCheck={false} rows={2} placeholder="https://… 或 vmess://… 或 proxies:"
                className="fld mono scroll-thin min-h-9 resize-none bg-[var(--surface)] px-[var(--sp-3)] py-[var(--sp-2)] text-[length:var(--fs-body)] text-[var(--text)] outline-none" />
              {isUrl && <Check label="这是我自己的 ofVPN / 自建 VPS 订阅（支持多个）" checked={own} onChange={setOwn} />}
              {busy ? <div className="text-[length:var(--fs-caption)] text-[var(--muted)]">正在识别…</div>
                : err ? <div role="alert" className="text-[length:var(--fs-caption)] text-[var(--bad)]">{err}</div>
                : pv ? (
                  <div className="flex items-baseline justify-between gap-[var(--sp-2)] text-[length:var(--fs-caption)]" data-testid="onboard-preview">
                    <span className="text-[var(--muted)]">识别为 <span className="font-medium text-[var(--text)]">{pv.format}</span></span>
                    <span className="text-[length:var(--fs-body)] font-semibold text-[var(--ok)]">{pv.ok} 条可用线路</span>
                  </div>
                ) : null}
              <div className="text-[length:var(--fs-caption)] leading-relaxed text-[var(--muted)]">第三方订阅只导入线路，且默认需连接后在线测速验证真实可用性。{DOWN_COPY}</div>
            </div>
          </Step>
          <Step title="核对订阅">
            <div className="flex flex-col gap-[var(--sp-2)] pb-1">
              <div className="page-title">核对订阅链接</div>
              <div className="text-[length:var(--fs-caption)] leading-relaxed text-[var(--muted)]">订阅链接只保存在这台电脑上，用来拉取线路，不会上传到任何地方。</div>
              <div className="flex h-[36px] items-center gap-[var(--sp-3)] rounded-[var(--r-ctrl)] border border-[var(--line2)] bg-[var(--surface)] px-[var(--sp-3)]">
                <span className="mono min-w-0 flex-1 truncate text-[length:var(--fs-caption)]">{masked}</span>
                <span className="shrink-0 text-[length:var(--fs-caption)] text-[var(--muted)]">{pv ? `${pv.ok} 条线路` : ''}</span>
              </div>
              {pv && (
                <div className="flex flex-col gap-[var(--sp-2)] rounded-[var(--r-ctrl)] bg-[var(--bg)] px-[var(--sp-3)] py-[var(--sp-2)]">
                  <div className="flex flex-wrap gap-[var(--sp-1)]">
                    {pv.protos.map(([p, n]) => <span key={p} className="tag">{p} {n}</span>)}
                    {pv.insecure > 0 && <span className="tag border-0 bg-[var(--warn-bg)] text-[var(--warn)]">未校验证书 {pv.insecure} · 默认略过</span>}
                  </div>
                  {pv.skipped.length > 0 && <p className="text-[length:var(--fs-caption)] text-[var(--muted)]">有 {pv.skipped.length} 条线路这次用不了，已略过</p>}
                </div>
              )}
              <div data-testid="first-connect-note" className="flex flex-col gap-[var(--sp-1)] rounded-[var(--r-ctrl)] border border-[var(--line)] bg-[var(--bg)] px-[var(--sp-3)] py-[var(--sp-2)] text-[length:var(--fs-caption)] leading-relaxed text-[var(--muted)]">
                <div className="font-semibold text-[var(--text)]">第一次连接前</div>
                {FIRST_CONNECT_NOTE.map(n => <div key={n}>{n}</div>)}
              </div>
            </div>
          </Step>
          <Step title="完成导入">
            <div className="flex flex-col gap-[var(--sp-3)] pb-1">
              <div>
                <div className="page-title">{busy ? '正在导入…' : res ? `已导入 ${res.ok} 条线路` : '导入失败'}</div>
                {res && <div className="mt-1 text-[length:var(--fs-caption)] leading-relaxed text-[var(--muted)]">
                  {res.skipped.length > 0 ? `有 ${res.skipped.length} 条线路这次用不了，已略过。` : '全部可用线路已准备就绪。'}
                  {res.insecure > 0 && ` ${res.insecure} 条未校验证书的线路已默认略过。`}
                </div>}
                {err && <div role="alert" className="mt-1 text-[length:var(--fs-caption)] text-[var(--bad)]">{err}</div>}
                {err && !busy && !res && <button type="button" className="btn btn-sm mt-2 self-start"
                  onClick={() => { setRes(null); setNonce(n => n + 1); }}>重试导入</button>}
              </div>

              {/* 零阻塞实时外观选择：默认 Apple 风格，点击即刻看到整个窗口切换 */}
              <div className="flex flex-col gap-2 border-t border-[var(--line)] pt-3">
                <div className="flex items-baseline justify-between">
                  <span className="text-[length:var(--fs-body)] font-semibold">选择喜欢的外观体系</span>
                  <span className="text-[length:var(--fs-caption)] text-[var(--muted)]">随时可在设置中切换</span>
                </div>
                <div className="flex gap-2.5">
                  <StyleChoiceCard value="classic" active={uiStyle === 'classic'} title="Apple 风格"
                    desc="通透液态玻璃与圆润卡片，温润克制" onPick={() => setUiStyle('classic')} />
                  <StyleChoiceCard value="win11" active={uiStyle === 'win11'} title="Windows 11"
                    desc="Fluent 2 原生质感，锐利干练" onPick={() => setUiStyle('win11')} />
                </div>
              </div>
            </div>
          </Step>
        </Stepper>
        <div className="flex w-[480px] max-w-full flex-col items-center gap-[var(--sp-1)]">
          {showBackup
            ? <BackupPanel importOnly onDone={() => { setPage('home'); setView('main'); }} />
            : <button type="button" onClick={() => setShowBackup(true)} className="tbtn text-[length:var(--fs-caption)] text-[var(--muted)] hover:text-[var(--text)]">有备份文件？恢复备份</button>}
          <button type="button" onClick={() => { skip(); setPage('home'); setView('main'); }}
            className="tbtn text-[length:var(--fs-caption)] text-[var(--muted)] hover:text-[var(--text)]">
            跳过，先进主界面（订阅稍后可在「线路 → 来源」添加）
          </button>
        </div>
      </div>
    </WinFrame>
  );
}

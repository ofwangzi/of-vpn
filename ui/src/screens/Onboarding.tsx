import { useState } from 'react';
import Grainient from '../components/rb/Grainient/Grainient';
import Stepper, { Step } from '../components/rb/Stepper/Stepper';
import { DEMO_TOKEN } from '../data';
import { useApp } from '../store';
import { OrbStatic } from '../ui/OfOrb';
import { WinFrame } from '../ui/Win';
import { TokenField } from './Settings';

export default function Onboarding() {
  const { mode, t, setView, setPage } = useApp();
  const q = new URLSearchParams(location.search);
  const [step, setStep] = useState(Number(q.get('step') || 2));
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
          <div className="text-[22px] font-semibold tracking-[-0.02em]">ofVPN</div>
          <div className="text-[12.5px] text-[var(--muted)]">A space for what if.</div>
        </div>
        <Stepper initialStep={step} onStepChange={setStep} onFinalStepCompleted={() => { setPage('home'); setView('main'); }}
          theme={mode} indicator="numbers" orientation="horizontal" transition="fade" linear showFooter radius={16} frame
          accentColor={t.text} width={460} backButtonText="上一步" nextButtonText="下一步" completeButtonText="开始使用">
          <Step title="粘贴订阅">
            <div className="flex flex-col gap-2 pb-1">
              <div className="text-[15px] font-semibold">粘贴订阅地址</div>
              <div className="text-[12.5px] leading-relaxed text-[var(--muted)]">自己的订阅，或别人的订阅地址、分享链接、Clash YAML 都可以。识别到剪贴板里的链接会先问你，不会自动导入。</div>
              <input defaultValue="https://sub.example.invalid/s/••••••••" className="mono h-9 rounded-lg border border-[var(--line2)] bg-[var(--bg)] px-3 text-[12.5px] text-[var(--text)] outline-none" />
              <div className="text-[11.5px] leading-relaxed text-[var(--muted)]">别人的订阅只导入节点，规则和 DNS 用 ofVPN 自己的，不会回落直连。</div>
            </div>
          </Step>
          <Step title="校验令牌">
            <div className="flex flex-col gap-2 pb-1">
              <div className="text-[15px] font-semibold">校验订阅令牌</div>
              <div className="text-[12.5px] leading-relaxed text-[var(--muted)]">令牌只保存在本机，用于从订阅接口拉取节点，不会上传到任何地方。</div>
              <TokenField token={DEMO_TOKEN} />
            </div>
          </Step>
          <Step title="完成导入">
            <div className="flex flex-col gap-2 pb-1">
              <div className="text-[15px] font-semibold">已导入 11 个节点</div>
              <div className="text-[12.5px] leading-relaxed text-[var(--muted)]">CF WS 4 · CF gRPC 2 · Hysteria2 2 · REALITY 3。已跳过 1 个 Hysteria2 节点（证书指纹转换失败）。</div>
            </div>
          </Step>
        </Stepper>
      </div>
    </WinFrame>
  );
}

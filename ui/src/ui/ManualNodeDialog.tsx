import { useEffect, useRef, useState } from 'react';
import GlideSelect from '../components/rb/GlideSelect/GlideSelect';
import { userMsg } from '../copy';
import { useApp } from '../store';
import { Check } from '../screens/Nodes';
import { Dialog, SegmentedControl } from './kit';
import { GlassBtn } from './gl/NativeGlass';
import {
  emptyManualForm,
  formToNode,
  MANUAL_PROTOCOLS,
  nodeToForm,
  SS_METHODS,
  switchManualProtocol,
  TUIC_CONGESTION,
  TUIC_UDP_MODES,
  validateManualForm,
  VMESS_CIPHERS,
  type ManualNodeForm,
  type ManualProtocol,
  type TransportType,
  type VlessSecType,
} from './manualNodeModel';

function SecretInput({
  label,
  value,
  onChange,
  placeholder,
  fieldKey,
  revealed,
  onToggle,
}: {
  label: string;
  value: string;
  onChange: (v: string) => void;
  placeholder?: string;
  fieldKey: string;
  revealed: boolean;
  onToggle: () => void;
}) {
  const { tr } = useApp();
  return (
    <label className="flex flex-col gap-1">
      <span className="text-[length:var(--fs-caption)] font-medium text-[var(--muted)]">{label}</span>
      <div className="flex items-center gap-1.5">
        <input
          type={revealed ? 'text' : 'password'}
          value={value}
          onChange={e => onChange(e.target.value)}
          placeholder={placeholder}
          autoComplete="off"
          spellCheck={false}
          data-testid={`manual-field-${fieldKey}`}
          className="fld mono h-[34px] min-w-0 flex-1 px-2.5 text-[length:var(--fs-caption)] text-[var(--text)] outline-none placeholder:text-[var(--muted)]"
        />
        <button
          type="button"
          aria-pressed={revealed}
          aria-label={tr(revealed ? 'manual.hideAria' : 'manual.revealAria', { field: label })}
          data-testid={`manual-reveal-${fieldKey}`}
          onClick={onToggle}
          className="btn btn-sm shrink-0 px-2.5 text-[length:var(--fs-caption)]"
        >
          {revealed ? tr('common.hide') : tr('common.show')}
        </button>
      </div>
    </label>
  );
}

export function ManualNodeDialog({
  editName,
  onClose,
}: {
  editName: string | null;
  onClose: () => void;
}) {
  const { addManualNode, getManualNode, updateManualNode, deleteManualNode, askConfirm, toast, t, rCtrl, tr } = useApp();
  const isEdit = editName !== null;
  const [mode, setMode] = useState<'link' | 'form'>(isEdit ? 'form' : 'link');
  const [link, setLink] = useState('');
  const [form, setForm] = useState<ManualNodeForm>(() => emptyManualForm('vless'));
  const [loading, setLoading] = useState(isEdit);
  const [loadFailed, setLoadFailed] = useState(false);
  const [saving, setSaving] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [revealed, setRevealed] = useState<Record<string, boolean>>({});
  const linkRef = useRef<HTMLTextAreaElement>(null);
  const nameRef = useRef<HTMLInputElement>(null);

  const drafts = useRef<Partial<Record<ManualProtocol, ManualNodeForm>>>({});
  const busy = useRef(false);
  const callbacks = useRef({ getManualNode, tr });
  useEffect(() => { callbacks.current = { getManualNode, tr }; }, [getManualNode, tr]);

  // A store rerender can replace its callbacks while the user is typing.
  // Nodes keys the dialog by edit target, so every target starts with fresh state.
  useEffect(() => {
    if (editName === null) return;
    let dead = false;
    void callbacks.current.getManualNode(editName).then(node => {
      if (!dead) setForm(nodeToForm(node));
    }).catch(e => {
      if (!dead) {
        setLoadFailed(true);
        setErr(userMsg(e, callbacks.current.tr('err.actionFailed')));
      }
    }).finally(() => { if (!dead) setLoading(false); });
    return () => { dead = true; };
  }, [editName]);

  const changeProtocol = (protocol: ManualProtocol) => {
    if (busy.current || protocol === form.protocol) return;
    setErr(null);
    setRevealed({});
    setForm(switchManualProtocol(form, protocol, drafts.current));
  };

  const setField = <K extends keyof ManualNodeForm>(k: K, v: ManualNodeForm[K]) => {
    setErr(null);
    if (k === 'vlessSecurity') setRevealed({});
    setForm(prev => ({ ...prev, [k]: v }));
  };
  const toggleReveal = (key: string) => setRevealed(prev => ({ ...prev, [key]: !prev[key] }));

  const unavailable = saving || loading || loadFailed;
  const close = () => { if (!busy.current) onClose(); };
  const save = async () => {
    if (busy.current || unavailable) return;
    const byLink = editName === null && mode === 'link';
    const vErr = byLink ? (link.trim() ? null : 'manual.errLinkEmpty') : validateManualForm(form);
    if (vErr) {
      setErr(vErr === 'manual.alterId' ? `${tr(vErr)} (0–4294967295)` : tr(vErr));
      return;
    }
    busy.current = true;
    setSaving(true);
    setErr(null);
    try {
      if (editName !== null) {
        const updated = await updateManualNode(editName, formToNode(form));
        toast({ title: tr('manual.updatedToast', { name: updated }), tone: 'ok' });
      } else {
        const added = byLink ? await addManualNode(link.trim(), null) : await addManualNode(null, formToNode(form));
        toast({ title: tr('manual.addedToast', { name: added }), tone: 'ok' });
      }
      onClose();
    } catch (e) {
      setErr(userMsg(e, tr('err.actionFailed')));
    } finally {
      busy.current = false;
      setSaving(false);
    }
  };

  const remove = async () => {
    if (editName === null || busy.current || unavailable) return;
    busy.current = true;
    try {
      const ok = await askConfirm(tr('nodes.deleteManualConfirm', { name: editName }), tr('common.delete'), { danger: true });
      if (!ok) return;
      setSaving(true);
      if (await deleteManualNode(editName)) {
        toast({ title: tr('nodes.deletedManualToast', { name: editName }), tone: 'warn' });
        onClose();
      }
    } catch (e) {
      setErr(userMsg(e, tr('err.actionFailed')));
    } finally {
      busy.current = false;
      setSaving(false);
    }
  };

  const hasTransport = form.protocol === 'vless' || form.protocol === 'vmess' || form.protocol === 'trojan';
  const showTlsFields =
    (form.protocol === 'vless' && form.vlessSecurity === 'tls') ||
    (form.protocol === 'vmess' && form.tlsEnabled) ||
    form.protocol === 'trojan' ||
    form.protocol === 'tuic' ||
    form.protocol === 'anytls';

  const selectProps = {
    size: 'md' as const,
    radius: rCtrl,
    glideDuration: 160,
    popDuration: 140,
    accentColor: t.accent,
    surfaceColor: t.elevated,
    highlightColor: t.track,
    textColor: t.text,
  };

  return (
    <Dialog
      title={isEdit ? tr('manual.editTitle') : tr('manual.addTitle')}
      description={isEdit ? tr('manual.editDesc') : tr('manual.addDesc')}
      onClose={close}
      width={500}
      initialFocus={mode === 'link' ? linkRef : nameRef}
      testid="manual-node-dialog"
      footer={
        <div className="flex w-full flex-wrap items-center justify-between gap-2">
          <div>
            {isEdit && (
              <button
                type="button"
                disabled={unavailable}
                onClick={() => void remove()}
                data-testid="manual-node-delete"
                className="btn btn-sm text-[var(--bad)] disabled:opacity-50"
              >
                {tr('nodes.deleteManual')}
              </button>
            )}
          </div>
          <div className="ml-auto flex items-center gap-2">
            <GlassBtn variant="clear" size="sm" elevation="inset" onClick={close}>{tr('common.cancel')}</GlassBtn>
            <GlassBtn
              variant="accent"
              size="sm"
              disabled={unavailable}
              onClick={() => void save()}
              data-testid="manual-node-save"
            >
              {saving ? tr('common.saving') : tr('common.save')}
            </GlassBtn>
          </div>
        </div>
      }
    >
      <div className="flex flex-col gap-3">
        {!isEdit && (
          <SegmentedControl<'link' | 'form'>
            label={tr('manual.modeLabel')}
            value={mode}
            onChange={v => { setErr(null); setRevealed({}); setMode(v); }}
            items={[
              { value: 'link', label: tr('manual.modeLink') },
              { value: 'form', label: tr('manual.modeForm') },
            ]}
          />
        )}

        {loading ? (
          <div className="py-6 text-center text-[length:var(--fs-caption)] text-[var(--muted)]">{tr('manual.loading')}</div>
        ) : loadFailed ? null : !isEdit && mode === 'link' ? (
          <div className="flex flex-col gap-2">
            <label className="flex flex-col gap-1">
              <span className="text-[length:var(--fs-caption)] font-medium text-[var(--muted)]">{tr('manual.linkLabel')}</span>
              <textarea
                ref={linkRef}
                rows={4}
                value={link}
                onChange={e => { setErr(null); setLink(e.target.value); }}
                placeholder={tr('manual.linkPlaceholder')}
                autoComplete="off"
                spellCheck={false}
                data-testid="manual-link-input"
                className="fld mono w-full resize-y p-2.5 text-[length:var(--fs-caption)] leading-relaxed text-[var(--text)] outline-none placeholder:text-[var(--muted)]"
              />
            </label>
            <p className="text-[length:var(--fs-caption)] leading-relaxed text-[var(--muted)]">{tr('manual.linkHint')}</p>
          </div>
        ) : (
          <div className="flex flex-col gap-3">
            <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
              <div className="flex flex-col gap-1">
                <span className="text-[length:var(--fs-caption)] font-medium text-[var(--muted)]">{tr('manual.protocol')}</span>
                <GlideSelect
                  value={form.protocol}
                  onChange={v => changeProtocol(v as ManualProtocol)}
                  options={MANUAL_PROTOCOLS}
                  ariaLabel={tr('manual.protocol')}
                  menuWidth={180}
                  {...selectProps}
                />
              </div>
              <label className="flex flex-col gap-1">
                <span className="text-[length:var(--fs-caption)] font-medium text-[var(--muted)]">{tr('manual.name')}</span>
                <input
                  ref={nameRef}
                  type="text"
                  value={form.name}
                  onChange={e => setField('name', e.target.value)}
                  placeholder={tr('manual.namePlaceholder')}
                  maxLength={64}
                  data-testid="manual-field-name"
                  className="fld h-[34px] px-2.5 text-[length:var(--fs-caption)] text-[var(--text)] outline-none placeholder:text-[var(--muted)]"
                />
              </label>
            </div>

            <div className="grid grid-cols-[minmax(0,1fr)_96px] gap-2.5">
              <label className="flex flex-col gap-1">
                <span className="text-[length:var(--fs-caption)] font-medium text-[var(--muted)]">{tr('manual.server')}</span>
                <input
                  type="text"
                  value={form.server}
                  onChange={e => setField('server', e.target.value)}
                  placeholder={tr('manual.serverPlaceholder')}
                  autoComplete="off"
                  spellCheck={false}
                  data-testid="manual-field-server"
                  className="fld mono h-[34px] px-2.5 text-[length:var(--fs-caption)] text-[var(--text)] outline-none placeholder:text-[var(--muted)]"
                />
              </label>
              <label className="flex flex-col gap-1">
                <span className="text-[length:var(--fs-caption)] font-medium text-[var(--muted)]">{tr('manual.port')}</span>
                <input
                  type="number"
                  min={1}
                  max={65535}
                  value={form.port}
                  onChange={e => setField('port', e.target.value)}
                  data-testid="manual-field-port"
                  className="fld mono tnum h-[34px] px-2.5 text-[length:var(--fs-caption)] text-[var(--text)] outline-none"
                />
              </label>
            </div>

            {(form.protocol === 'vless' || form.protocol === 'vmess' || form.protocol === 'tuic') && (
              <SecretInput
                label={tr('manual.uuid')}
                value={form.uuid}
                onChange={v => setField('uuid', v)}
                placeholder={tr('manual.uuidPlaceholder')}
                fieldKey="uuid"
                revealed={!!revealed.uuid}
                onToggle={() => toggleReveal('uuid')}
              />
            )}

            {(form.protocol === 'trojan' || form.protocol === 'shadowsocks' || form.protocol === 'hysteria2' || form.protocol === 'tuic' || form.protocol === 'anytls') && (
              <SecretInput
                label={tr('manual.password')}
                value={form.password}
                onChange={v => setField('password', v)}
                placeholder={tr('manual.passwordPlaceholder')}
                fieldKey="password"
                revealed={!!revealed.password}
                onToggle={() => toggleReveal('password')}
              />
            )}

            {form.protocol === 'shadowsocks' && (
              <div className="flex flex-col gap-1">
                <span className="text-[length:var(--fs-caption)] font-medium text-[var(--muted)]">{tr('manual.method')}</span>
                <GlideSelect
                  value={form.method}
                  onChange={v => setField('method', v)}
                  options={SS_METHODS.map(m => ({ value: m, label: m }))}
                  ariaLabel={tr('manual.method')}
                  menuWidth={260}
                  {...selectProps}
                />
              </div>
            )}

            {form.protocol === 'vmess' && (
              <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                <div className="flex flex-col gap-1">
                  <span className="text-[length:var(--fs-caption)] font-medium text-[var(--muted)]">{tr('manual.cipher')}</span>
                  <GlideSelect
                    value={form.cipher}
                    onChange={v => setField('cipher', v)}
                    options={VMESS_CIPHERS.map(c => ({ value: c, label: c }))}
                    ariaLabel={tr('manual.cipher')}
                    menuWidth={200}
                    {...selectProps}
                  />
                </div>
                <label className="flex flex-col gap-1">
                  <span className="text-[length:var(--fs-caption)] font-medium text-[var(--muted)]">{tr('manual.alterId')}</span>
                  <input
                    type="number"
                    min={0}
                    value={form.alterId}
                    onChange={e => setField('alterId', e.target.value)}
                    className="fld mono tnum h-[34px] px-2.5 text-[length:var(--fs-caption)] text-[var(--text)] outline-none"
                  />
                </label>
              </div>
            )}

            {form.protocol === 'vless' && (
              <>
                <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                  <div className="flex flex-col gap-1">
                    <span className="text-[length:var(--fs-caption)] font-medium text-[var(--muted)]">{tr('manual.security')}</span>
                    <SegmentedControl<VlessSecType>
                      label={tr('manual.security')}
                      value={form.vlessSecurity}
                      onChange={v => setField('vlessSecurity', v)}
                      items={[
                        { value: 'tls', label: tr('manual.secTls') },
                        { value: 'reality', label: tr('manual.secReality') },
                        { value: 'none', label: tr('manual.secNone') },
                      ]}
                    />
                  </div>
                  <label className="flex flex-col gap-1">
                    <span className="text-[length:var(--fs-caption)] font-medium text-[var(--muted)]">{tr('manual.flow')}</span>
                    <input
                      type="text"
                      value={form.flow}
                      onChange={e => setField('flow', e.target.value)}
                      placeholder={tr('manual.flowPlaceholder')}
                      spellCheck={false}
                      className="fld mono h-[34px] px-2.5 text-[length:var(--fs-caption)] text-[var(--text)] outline-none placeholder:text-[var(--muted)]"
                    />
                  </label>
                </div>

                {form.vlessSecurity === 'reality' && (
                  <div className="flex flex-col gap-2.5 rounded-[var(--r-ctrl)] border border-[var(--line)] bg-[var(--bg)] p-2.5">
                    <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                      <label className="flex flex-col gap-1">
                        <span className="text-[length:var(--fs-caption)] font-medium text-[var(--muted)]">{tr('manual.sniRequired')}</span>
                        <input
                          type="text"
                          value={form.sni}
                          onChange={e => setField('sni', e.target.value)}
                          placeholder={tr('manual.sniPlaceholder')}
                          spellCheck={false}
                          className="fld mono h-[34px] px-2.5 text-[length:var(--fs-caption)] text-[var(--text)] outline-none placeholder:text-[var(--muted)]"
                        />
                      </label>
                      <label className="flex flex-col gap-1">
                        <span className="text-[length:var(--fs-caption)] font-medium text-[var(--muted)]">{tr('manual.fingerprint')}</span>
                        <input
                          type="text"
                          value={form.fingerprint}
                          onChange={e => setField('fingerprint', e.target.value)}
                          placeholder={tr('manual.fingerprintPlaceholder')}
                          spellCheck={false}
                          className="fld mono h-[34px] px-2.5 text-[length:var(--fs-caption)] text-[var(--text)] outline-none placeholder:text-[var(--muted)]"
                        />
                      </label>
                    </div>
                    <SecretInput
                      label={tr('manual.realityPubKey')}
                      value={form.realityPublicKey}
                      onChange={v => setField('realityPublicKey', v)}
                      fieldKey="realityPublicKey"
                      revealed={!!revealed.realityPublicKey}
                      onToggle={() => toggleReveal('realityPublicKey')}
                    />
                    <SecretInput
                      label={tr('manual.realityShortId')}
                      value={form.realityShortId}
                      onChange={v => setField('realityShortId', v)}
                      fieldKey="realityShortId"
                      revealed={!!revealed.realityShortId}
                      onToggle={() => toggleReveal('realityShortId')}
                    />
                  </div>
                )}
              </>
            )}

            {form.protocol === 'vmess' && (
              <Check label={tr('manual.enableTls')} checked={form.tlsEnabled} onChange={v => setField('tlsEnabled', v)} />
            )}

            {showTlsFields && (
              <div className="flex flex-col gap-2.5 rounded-[var(--r-ctrl)] border border-[var(--line)] bg-[var(--bg)] p-2.5">
                <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                  <label className="flex flex-col gap-1">
                    <span className="text-[length:var(--fs-caption)] font-medium text-[var(--muted)]">{tr('manual.sni')}</span>
                    <input
                      type="text"
                      value={form.sni}
                      onChange={e => setField('sni', e.target.value)}
                      placeholder={tr('manual.sniPlaceholder')}
                      spellCheck={false}
                      className="fld mono h-[34px] px-2.5 text-[length:var(--fs-caption)] text-[var(--text)] outline-none placeholder:text-[var(--muted)]"
                    />
                  </label>
                  <label className="flex flex-col gap-1">
                    <span className="text-[length:var(--fs-caption)] font-medium text-[var(--muted)]">{tr('manual.fingerprint')}</span>
                    <input
                      type="text"
                      value={form.fingerprint}
                      onChange={e => setField('fingerprint', e.target.value)}
                      placeholder={tr('manual.fingerprintPlaceholder')}
                      spellCheck={false}
                      className="fld mono h-[34px] px-2.5 text-[length:var(--fs-caption)] text-[var(--text)] outline-none placeholder:text-[var(--muted)]"
                    />
                  </label>
                </div>
                <label className="flex flex-col gap-1">
                  <span className="text-[length:var(--fs-caption)] font-medium text-[var(--muted)]">{tr('manual.alpn')}</span>
                  <input
                    type="text"
                    value={form.alpn}
                    onChange={e => setField('alpn', e.target.value)}
                    placeholder={tr('manual.alpnPlaceholder')}
                    spellCheck={false}
                    className="fld mono h-[34px] px-2.5 text-[length:var(--fs-caption)] text-[var(--text)] outline-none placeholder:text-[var(--muted)]"
                  />
                </label>
                <Check label={tr('manual.insecure')} checked={form.insecure} onChange={v => setField('insecure', v)} />
              </div>
            )}

            {hasTransport && (
              <div className="flex flex-col gap-2.5">
                <div className="flex flex-col gap-1">
                  <span className="text-[length:var(--fs-caption)] font-medium text-[var(--muted)]">{tr('manual.transport')}</span>
                  <SegmentedControl<TransportType>
                    label={tr('manual.transport')}
                    value={form.transport}
                    onChange={v => setField('transport', v)}
                    items={[
                      { value: 'tcp', label: tr('manual.trTcp') },
                      { value: 'ws', label: tr('manual.trWs') },
                      { value: 'grpc', label: tr('manual.trGrpc') },
                      { value: 'httpupgrade', label: tr('manual.trHttpUpgrade') },
                    ]}
                  />
                </div>
                {(form.transport === 'ws' || form.transport === 'httpupgrade') && (
                  <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                    <label className="flex flex-col gap-1">
                      <span className="text-[length:var(--fs-caption)] font-medium text-[var(--muted)]">{tr('manual.wsPath')}</span>
                      <input
                        type="text"
                        value={form.wsPath}
                        onChange={e => setField('wsPath', e.target.value)}
                        placeholder={tr('manual.wsPathPlaceholder')}
                        spellCheck={false}
                        className="fld mono h-[34px] px-2.5 text-[length:var(--fs-caption)] text-[var(--text)] outline-none"
                      />
                    </label>
                    <label className="flex flex-col gap-1">
                      <span className="text-[length:var(--fs-caption)] font-medium text-[var(--muted)]">{tr('manual.wsHost')}</span>
                      <input
                        type="text"
                        value={form.wsHost}
                        onChange={e => setField('wsHost', e.target.value)}
                        placeholder={tr('manual.sniPlaceholder')}
                        spellCheck={false}
                        className="fld mono h-[34px] px-2.5 text-[length:var(--fs-caption)] text-[var(--text)] outline-none placeholder:text-[var(--muted)]"
                      />
                    </label>
                  </div>
                )}
                {form.transport === 'grpc' && (
                  <label className="flex flex-col gap-1">
                    <span className="text-[length:var(--fs-caption)] font-medium text-[var(--muted)]">{tr('manual.grpcService')}</span>
                    <input
                      type="text"
                      value={form.grpcService}
                      onChange={e => setField('grpcService', e.target.value)}
                      spellCheck={false}
                      className="fld mono h-[34px] px-2.5 text-[length:var(--fs-caption)] text-[var(--text)] outline-none"
                    />
                  </label>
                )}
              </div>
            )}

            {form.protocol === 'hysteria2' && (
              <div className="flex flex-col gap-2.5">
                <label className="flex flex-col gap-1">
                  <span className="text-[length:var(--fs-caption)] font-medium text-[var(--muted)]">{tr('manual.sni')}</span>
                  <input
                    type="text"
                    value={form.sni}
                    onChange={e => setField('sni', e.target.value)}
                    placeholder={tr('manual.sniPlaceholder')}
                    spellCheck={false}
                    className="fld mono h-[34px] px-2.5 text-[length:var(--fs-caption)] text-[var(--text)] outline-none placeholder:text-[var(--muted)]"
                  />
                </label>
                <SecretInput
                  label={tr('manual.obfsPassword')}
                  value={form.obfsPassword}
                  onChange={v => setField('obfsPassword', v)}
                  fieldKey="obfsPassword"
                  revealed={!!revealed.obfsPassword}
                  onToggle={() => toggleReveal('obfsPassword')}
                />
                <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                  <label className="flex flex-col gap-1">
                    <span className="text-[length:var(--fs-caption)] font-medium text-[var(--muted)]">{tr('manual.serverPorts')}</span>
                    <input
                      type="text"
                      value={form.serverPorts}
                      onChange={e => setField('serverPorts', e.target.value)}
                      placeholder={tr('manual.serverPortsPlaceholder')}
                      spellCheck={false}
                      className="fld mono h-[34px] px-2.5 text-[length:var(--fs-caption)] text-[var(--text)] outline-none placeholder:text-[var(--muted)]"
                    />
                  </label>
                  <label className="flex flex-col gap-1">
                    <span className="text-[length:var(--fs-caption)] font-medium text-[var(--muted)]">{tr('manual.hopInterval')}</span>
                    <input
                      type="text"
                      value={form.hopInterval}
                      onChange={e => setField('hopInterval', e.target.value)}
                      placeholder={tr('manual.hopIntervalPlaceholder')}
                      spellCheck={false}
                      className="fld mono h-[34px] px-2.5 text-[length:var(--fs-caption)] text-[var(--text)] outline-none placeholder:text-[var(--muted)]"
                    />
                  </label>
                </div>
                <Check label={tr('manual.insecure')} checked={form.insecure} onChange={v => setField('insecure', v)} />
              </div>
            )}

            {form.protocol === 'tuic' && (
              <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                <div className="flex flex-col gap-1">
                  <span className="text-[length:var(--fs-caption)] font-medium text-[var(--muted)]">{tr('manual.tuicCc')}</span>
                  <GlideSelect
                    value={form.tuicCc}
                    onChange={v => setField('tuicCc', v)}
                    options={TUIC_CONGESTION.map(c => ({ value: c, label: c }))}
                    ariaLabel={tr('manual.tuicCc')}
                    menuWidth={160}
                    {...selectProps}
                  />
                </div>
                <div className="flex flex-col gap-1">
                  <span className="text-[length:var(--fs-caption)] font-medium text-[var(--muted)]">{tr('manual.tuicUdp')}</span>
                  <GlideSelect
                    value={form.tuicUdp}
                    onChange={v => setField('tuicUdp', v)}
                    options={TUIC_UDP_MODES.map(m => ({ value: m, label: m }))}
                    ariaLabel={tr('manual.tuicUdp')}
                    menuWidth={160}
                    {...selectProps}
                  />
                </div>
              </div>
            )}

            {form.protocol === 'wireguard' && (
              <>
                <SecretInput
                  label={tr('manual.wgPrivateKey')}
                  value={form.wgPrivateKey}
                  onChange={v => setField('wgPrivateKey', v)}
                  placeholder={tr('manual.wgKeyPlaceholder')}
                  fieldKey="wgPrivateKey"
                  revealed={!!revealed.wgPrivateKey}
                  onToggle={() => toggleReveal('wgPrivateKey')}
                />
                <label className="flex flex-col gap-1">
                  <span className="text-[length:var(--fs-caption)] font-medium text-[var(--muted)]">{tr('manual.wgPublicKey')}</span>
                  <input
                    type="text"
                    value={form.wgPublicKey}
                    onChange={e => setField('wgPublicKey', e.target.value)}
                    placeholder={tr('manual.wgKeyPlaceholder')}
                    autoComplete="off"
                    spellCheck={false}
                    data-testid="manual-field-wgPublicKey"
                    className="fld mono h-[34px] px-2.5 text-[length:var(--fs-caption)] text-[var(--text)] outline-none placeholder:text-[var(--muted)]"
                  />
                </label>
                <SecretInput
                  label={tr('manual.wgPreSharedKey')}
                  value={form.wgPreSharedKey}
                  onChange={v => setField('wgPreSharedKey', v)}
                  placeholder={tr('manual.optionalPlaceholder')}
                  fieldKey="wgPreSharedKey"
                  revealed={!!revealed.wgPreSharedKey}
                  onToggle={() => toggleReveal('wgPreSharedKey')}
                />
                <label className="flex flex-col gap-1">
                  <span className="text-[length:var(--fs-caption)] font-medium text-[var(--muted)]">{tr('manual.wgLocalAddress')}</span>
                  <input
                    type="text"
                    value={form.wgLocalAddress}
                    onChange={e => setField('wgLocalAddress', e.target.value)}
                    placeholder={tr('manual.wgLocalAddressPlaceholder')}
                    autoComplete="off"
                    spellCheck={false}
                    data-testid="manual-field-wgLocalAddress"
                    className="fld mono h-[34px] px-2.5 text-[length:var(--fs-caption)] text-[var(--text)] outline-none placeholder:text-[var(--muted)]"
                  />
                </label>
                <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
                <label className="flex flex-col gap-1">
                  <span className="text-[length:var(--fs-caption)] font-medium text-[var(--muted)]">{tr('manual.wgMtu')}</span>
                  <input
                    type="number"
                    value={form.wgMtu}
                    onChange={e => setField('wgMtu', e.target.value)}
                    placeholder={tr('manual.optionalPlaceholder')}
                    autoComplete="off"
                    spellCheck={false}
                    data-testid="manual-field-wgMtu"
                    className="fld mono h-[34px] px-2.5 text-[length:var(--fs-caption)] text-[var(--text)] outline-none placeholder:text-[var(--muted)]"
                  />
                </label>
                <label className="flex flex-col gap-1">
                  <span className="text-[length:var(--fs-caption)] font-medium text-[var(--muted)]">{tr('manual.wgReserved')}</span>
                  <input
                    type="text"
                    value={form.wgReserved}
                    onChange={e => setField('wgReserved', e.target.value)}
                    placeholder={tr('manual.wgReservedPlaceholder')}
                    autoComplete="off"
                    spellCheck={false}
                    data-testid="manual-field-wgReserved"
                    className="fld mono h-[34px] px-2.5 text-[length:var(--fs-caption)] text-[var(--text)] outline-none placeholder:text-[var(--muted)]"
                  />
                </label>
                <label className="flex flex-col gap-1">
                  <span className="text-[length:var(--fs-caption)] font-medium text-[var(--muted)]">{tr('manual.wgKeepalive')}</span>
                  <input
                    type="number"
                    value={form.wgKeepalive}
                    onChange={e => setField('wgKeepalive', e.target.value)}
                    placeholder={tr('manual.optionalPlaceholder')}
                    autoComplete="off"
                    spellCheck={false}
                    data-testid="manual-field-wgKeepalive"
                    className="fld mono h-[34px] px-2.5 text-[length:var(--fs-caption)] text-[var(--text)] outline-none placeholder:text-[var(--muted)]"
                  />
                </label>
                </div>
                <label className="flex flex-col gap-1">
                  <span className="text-[length:var(--fs-caption)] font-medium text-[var(--muted)]">{tr('manual.wgAllowedIps')}</span>
                  <input
                    type="text"
                    value={form.wgAllowedIps}
                    onChange={e => setField('wgAllowedIps', e.target.value)}
                    placeholder={tr('manual.wgAllowedIpsPlaceholder')}
                    autoComplete="off"
                    spellCheck={false}
                    data-testid="manual-field-wgAllowedIps"
                    className="fld mono h-[34px] px-2.5 text-[length:var(--fs-caption)] text-[var(--text)] outline-none placeholder:text-[var(--muted)]"
                  />
                </label>
                {form.wgExtraPeers.length > 0 && (
                  <p className="text-[length:var(--fs-caption)] text-[var(--muted)]">{tr('manual.wgExtraPeers', { count: form.wgExtraPeers.length })}</p>
                )}
              </>
            )}

            <p className="text-[length:var(--fs-caption)] text-[var(--muted)]">{tr('manual.secretPrivacyHint')}</p>
          </div>
        )}

        {err && (
          <div role="alert" data-testid="manual-node-error" className="rounded-[var(--r-ctrl)] bg-[var(--bad-bg)] px-3 py-2 text-[length:var(--fs-caption)] text-[var(--bad)]">
            {err}
          </div>
        )}
      </div>
    </Dialog>
  );
}

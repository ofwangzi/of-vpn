import { useEffect, useMemo, useState, type ReactNode } from 'react';
import { api, IS_MOCK } from './backend';
import { Ctx, SpeedCtx, useApp, useStore } from './store';

const ZERO_SPEED = { up: 0, down: 0 };

function SpeedProvider({ children }: { children: ReactNode }) {
  const [speed, setSpeed] = useState(ZERO_SPEED);
  const { conn } = useApp();
  useEffect(() => {
    const off = api.on('traffic', x =>
      setSpeed({ up: Math.round((x.up / 1048576) * 10) / 10, down: Math.round((x.down / 1048576) * 10) / 10 }),
    );
    return () => { off(); };
  }, []);
  const value = useMemo(() => (conn === 'on' ? speed : ZERO_SPEED), [conn, speed]);
  return <SpeedCtx.Provider value={value}>{children}</SpeedCtx.Provider>;
}

export function StoreProvider({ children }: { children: ReactNode }) {
  const s = useStore();
  useEffect(() => {
    if (IS_MOCK) Reflect.set(window, '__app', s);
  }, [s]);
  return (
    <Ctx.Provider value={s}>
      <SpeedProvider>{children}</SpeedProvider>
    </Ctx.Provider>
  );
}

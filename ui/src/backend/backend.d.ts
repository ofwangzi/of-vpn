declare module '@backend' {
  import type { Api, AppState, ToastMsg } from './types';
  export const api: Api;
  /** mock-only demo hooks; `null` in production */
  export const demo: null | {
    samples: { yaml: string; links: string; url: string };
    setConn(c: AppState['conn']): void;
    ispFail(): void;
    toast(t: ToastMsg): void;
    traffic(up: number, down: number): void;
  };
}

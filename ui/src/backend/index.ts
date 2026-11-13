// `@backend` resolves to ./tauri.ts in production and ./mock.ts when VITE_BACKEND=mock
// (see vite.config.ts), so mock data and demo hooks never reach the production bundle.
export { api, demo } from '@backend';
export * from './types';
export const IS_MOCK = import.meta.env.VITE_BACKEND === 'mock';

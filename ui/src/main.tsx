import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import '@fontsource-variable/plus-jakarta-sans';
import '@fontsource-variable/noto-sans-sc';
import './index.css';
import App from './App';

// With the native drag-drop handler disabled (so the subscription drop zone receives HTML5
// file drops on Windows), a file dropped anywhere else would navigate the webview to it.
for (const type of ['dragover', 'drop']) {
  window.addEventListener(type, ev => {
    const e = ev as DragEvent;
    if (Array.from(e.dataTransfer?.types ?? []).includes('Files')) e.preventDefault();
  });
}

createRoot(document.getElementById('root')!).render(<StrictMode><App /></StrictMode>);

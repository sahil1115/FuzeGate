import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { App } from './App';
import './styles.css';

async function start(): Promise<void> {
  // Public preview build only (`vite build --mode pages`): a synthetic in-browser backend. The mode
  // is a build-time constant, so every other build drops this branch and the module entirely.
  if (import.meta.env.MODE === 'pages') {
    const { installPreview } = await import('./preview/backend');
    installPreview();
  }
  const root = document.getElementById('root');
  if (root !== null) {
    createRoot(root).render(
      <StrictMode>
        <App />
      </StrictMode>,
    );
  }
}

void start();

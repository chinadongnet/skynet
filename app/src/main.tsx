import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';

import './lib/theme';
import './styles/base.css';
import './styles/components.css';
import './styles/layout.css';
import './styles/pages.css';

import { App } from './App';
import { startSession } from './state/session';

void startSession();

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <App />
  </StrictMode>,
);

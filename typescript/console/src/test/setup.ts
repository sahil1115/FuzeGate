import '@testing-library/jest-dom/vitest';
import { cleanup } from '@testing-library/react';
import { afterEach } from 'vitest';
import { setCsrfToken } from '../api/http';

afterEach(() => {
  cleanup();
  setCsrfToken(null);
  window.location.hash = '';
});

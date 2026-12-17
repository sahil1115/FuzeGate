// FuzeGate console lint rules. Besides type-aware TypeScript checks, these forbid the browser
// features the console must never use (Phase 13, ADR-0019): raw HTML injection, dynamic code,
// persistent browser storage and cookies from script, and opening other windows or origins.
import js from '@eslint/js';
import { defineConfig } from 'eslint/config';
import reactHooks from 'eslint-plugin-react-hooks';
import globals from 'globals';
import tseslint from 'typescript-eslint';

const forbiddenSyntax = [
  {
    selector: "JSXAttribute[name.name='dangerouslySetInnerHTML']",
    message: 'Never render raw HTML: render text only.',
  },
  {
    selector: "MemberExpression[property.name=/^(innerHTML|outerHTML|insertAdjacentHTML)$/]",
    message: 'Never write HTML from script.',
  },
  {
    selector: "CallExpression[callee.property.name='write'][callee.object.name='document']",
    message: 'Never use document.write.',
  },
  {
    selector: "JSXAttribute[name.name='href'] > JSXExpressionContainer",
    message: 'Links are static strings only; never build a link from data.',
  },
  {
    selector: "JSXAttribute[name.name='src']",
    message: 'The console loads no images or frames from data.',
  },
];

export default defineConfig(
  { ignores: ['dist/**', 'dist-pages/**', 'node_modules/**', 'playwright-report/**', 'test-results/**'] },
  js.configs.recommended,
  ...tseslint.configs.strictTypeChecked,
  {
    languageOptions: {
      parserOptions: {
        projectService: { allowDefaultProject: ['eslint.config.js'] },
        tsconfigRootDir: import.meta.dirname,
      },
      globals: { ...globals.browser },
    },
    plugins: { 'react-hooks': reactHooks },
    rules: {
      ...reactHooks.configs.recommended.rules,
      'no-restricted-syntax': ['error', ...forbiddenSyntax],
      'no-restricted-globals': [
        'error',
        { name: 'localStorage', message: 'No secrets or state in browser storage.' },
        { name: 'sessionStorage', message: 'No secrets or state in browser storage.' },
        { name: 'indexedDB', message: 'No secrets or state in browser storage.' },
        { name: 'eval', message: 'No dynamic code.' },
      ],
      'no-restricted-properties': [
        'error',
        { object: 'window', property: 'localStorage' },
        { object: 'window', property: 'sessionStorage' },
        { object: 'window', property: 'indexedDB' },
        { object: 'window', property: 'open' },
        { object: 'document', property: 'cookie' },
        { object: 'window', property: 'eval' },
      ],
      'no-eval': 'error',
      'no-implied-eval': 'error',
      'no-new-func': 'error',
      '@typescript-eslint/restrict-template-expressions': ['error', { allowNumber: true }],
    },
  },
  {
    files: ['e2e/**', '**/*.test.ts', '**/*.test.tsx', 'src/test/**', '*.config.ts', '*.config.js'],
    languageOptions: { globals: { ...globals.node } },
    rules: {
      'no-restricted-syntax': 'off',
      'no-restricted-globals': 'off',
      'no-restricted-properties': 'off',
      '@typescript-eslint/no-non-null-assertion': 'off',
    },
  },
);

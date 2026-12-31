import { defineConfig } from '@playwright/test';

const baseURL = 'http://127.0.0.1:' + (process.env['NETWATCH_UI_PORT'] || '18099');

export default defineConfig({
  testDir: './e2e',
  workers: 1,
  use: { baseURL, screenshot: 'only-on-failure', trace: 'retain-on-failure' },
  webServer: {
    command: (process.env['NETWATCH_UI_PYTHON'] || 'python3') + ' frontend/e2e/serve.py',
    cwd: '..',
    url: baseURL + '/healthz',
    reuseExistingServer: false,
  },
});

import { expect, test, type Page } from '@playwright/test';

const tablet = '02:00:00:00:00:02';
const speaker = '02:00:00:00:00:01';

async function login(page: Page, path = '/', user = 'operator'): Promise<void> {
  await page.goto(path);
  await page.getByLabel('Username').fill(user);
  await page.getByLabel('Password', { exact: true }).fill('browser-fixture-only');
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
}

test('desktop inventory, URL filters, activity and keyboard navigation', async ({ page }, testInfo) => {
  await login(page, '/?owner=Alex');
  await expect(page.getByRole('combobox', { name: 'Owner', exact: true })).toHaveValue('Alex');
  await expect(page.getByText('1 of 4 devices')).toBeVisible();
  await page.getByRole('button', { name: 'Clear filters' }).click();
  await expect(page.getByText('4 of 4 devices')).toBeVisible();
  await page.screenshot({ path: testInfo.outputPath('desktop-light.png'), fullPage: true });
  await page.getByRole('searchbox').fill('living room');
  await expect(page.getByRole('link', { name: /Living room speaker/ })).toBeVisible();
  await expect(page.getByRole('link', { name: /Guest tablet/ })).toHaveCount(0);
  await page.reload();
  await expect(page.getByRole('searchbox')).toHaveValue('living room');
  const device = page.getByRole('link', { name: /Living room speaker/ });
  await device.focus();
  await device.press('Enter');
  await expect(page.getByRole('heading', { name: 'Living room speaker' })).toBeVisible();
  await page.getByRole('button', { name: 'Activity' }).click();
  await expect(page.getByText(/-54 dBm/)).toBeVisible();
  await page.getByRole('link', { name: /View all recent sightings/ }).click();
  await expect(page.getByLabel('Filter by MAC')).toHaveValue(speaker);
  await expect(page.getByText(/-54 dBm/)).toBeVisible();
  await expect(page.getByText(/-64 dBm/)).toHaveCount(0);
  await page.goto('/mqtt?event=policy_violation&network=Guest%20lab');
  await expect(page.getByRole('combobox', { name: 'Event', exact: true })).toHaveValue('policy_violation');
  await expect(page.getByRole('combobox', { name: 'Network', exact: true })).toHaveValue('Guest lab');
  await expect(page.getByText(/via web/)).toBeVisible();
});

test('mobile dark mode, review workflow, confirmation and settings bridge', async ({ page }, testInfo) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await login(page);
  await expect(page.getByText('4 of 4 devices')).toBeVisible();
  await page.getByLabel('Appearance').selectOption('dark');
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(390);
  await page.screenshot({ path: testInfo.outputPath('mobile-dark.png'), fullPage: true });
  await page.getByRole('button', { name: /Needs review/ }).click();
  await page.getByRole('link', { name: /Guest tablet/ }).click();
  await expect(page.getByLabel('Device type')).toHaveValue('camera');
  await expect(page.getByRole('checkbox', { name: 'Guest lab' })).toBeChecked();
  await page.getByRole('button', { name: 'Block device', exact: true }).click();
  await expect(page.getByRole('dialog')).toBeVisible();
  await expect(page.getByRole('button', { name: 'Cancel' })).toBeFocused();
  await page.keyboard.press('Escape');
  await expect(page.getByRole('dialog')).not.toBeVisible();
  await page.getByRole('button', { name: 'Approve device', exact: true }).click();
  await expect(page.getByText(/Device updated\./)).toBeVisible();
  await expect(page.getByText('Approved', { exact: true })).toBeVisible();
  await expect.poll(async () => {
    const response = await page.request.get('/api/ui/device/' + tablet, {
      headers: { Accept: 'application/json' },
    });
    return (await response.json()).device.allowed_ssids;
  }).toContain('Guest lab');
  await page.getByRole('link', { name: 'Back to devices' }).click();
  await expect(page).toHaveURL(/status=unapproved$/);
  await expect(page.getByText('No devices match')).toBeVisible();
  await page.locator('summary').filter({ hasText: 'Menu' }).click();
  await page.getByRole('navigation', { name: 'Mobile navigation' }).getByRole('link', { name: 'Settings' }).click();
  await expect(page.getByRole('heading', { name: 'Settings', exact: true })).toBeVisible();
  await expect(page.getByLabel('Appearance')).toHaveValue('dark');
  await page.getByRole('button', { name: 'Import database' }).click();
  await expect(page.getByRole('dialog')).toBeVisible();
  await page.getByLabel('Snapshot file').setInputFiles({
    name: 'invalid.db', mimeType: 'application/vnd.sqlite3', buffer: Buffer.from('invalid'),
  });
  await page.getByLabel('Type REPLACE to confirm').fill('wrong');
  await page.getByRole('button', { name: 'Import & replace' }).click();
  await expect(page.getByText(/type REPLACE to confirm/i, { exact: false }).filter({ hasText: /refusing/i })).toBeVisible();
  await page.keyboard.press('Escape');
  await expect(page.getByRole('dialog')).not.toBeVisible();
  const download = page.waitForEvent('download');
  await page.getByRole('link', { name: 'Export database' }).click();
  expect((await download).suggestedFilename()).toMatch(/\.db$/);
});

test('policies save for SSIDs with spaces and slash and survive reload', async ({ page }) => {
  await login(page, '/policies?ssid=Workshop%20%2F%20IoT');
  const workshop = page.locator('details').filter({ has: page.getByText('Workshop', { exact: true }) });
  await expect(workshop.getByLabel('VLAN')).toHaveValue('30');
  await workshop.getByLabel('Description').fill('Test policy description');
  await workshop.getByLabel('Automatically block unknown devices').uncheck();
  await workshop.getByRole('button', { name: 'Save policy' }).click();
  await expect(workshop.getByText('Policy saved.', { exact: true })).toBeVisible();
  await expect(workshop.getByText('Allows unknown devices')).toBeVisible();
  await page.reload();
  await expect(workshop.getByLabel('Description')).toHaveValue('Test policy description');
  await expect(workshop.getByLabel('Automatically block unknown devices')).not.toBeChecked();
});

test('session expiry offers sign-in and settings preserve user permissions', async ({ page }) => {
  await login(page, '/settings', 'viewer');
  await expect(page.getByRole('heading', { name: 'Your account' })).toBeVisible();
  await expect(page.getByRole('heading', { name: 'Users', exact: true })).toHaveCount(0);
  await page.goto('/networks');
  await expect(page.getByRole('heading', { name: 'Wired', exact: true })).toBeVisible();
  await expect(page.getByRole('link', { name: /Studio workstation/ })).toBeVisible();
  await page.goto('/');
  await expect(page.getByRole('button', { name: 'Refresh' })).toBeVisible();
  await page.context().clearCookies();
  await page.getByRole('button', { name: 'Refresh' }).click();
  await expect(page.getByRole('heading', { name: 'Sign-in required' })).toBeVisible();
  await expect(page.getByRole('link', { name: 'Sign in' })).toHaveAttribute('href', '/login?next=%2F');
});

test('controller rejection stays visible and retry clears both blocklists', async ({ page }, testInfo) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await login(page, '/?status=blocked');
  await page.getByLabel('Appearance').selectOption('dark');
  await expect(page.getByText('Blocked in UniFi', { exact: true })).toBeVisible();
  await page.screenshot({ path: testInfo.outputPath('01-before-blocked-mobile.png'), fullPage: true });
  await page.getByRole('link', { name: /Studio workstation/ }).click();
  await expect(page.getByText('Approved', { exact: true })).toBeVisible();
  await page.request.post('/fixture/controller/reject-wlan');
  await page.getByRole('button', { name: 'Unblock device', exact: true }).click();
  await expect(page.getByRole('dialog')).toBeVisible();
  await page.screenshot({ path: testInfo.outputPath('02-unblock-confirmation-mobile.png'), fullPage: true });
  await page.getByRole('dialog').getByRole('button', { name: 'Unblock device' }).click();
  await expect(page.getByText(/UniFi did not confirm/)).toBeVisible();
  await expect(page.getByText('Blocked in UniFi', { exact: true })).toBeVisible();
  await page.screenshot({ path: testInfo.outputPath('03-controller-rejection-mobile.png'), fullPage: true });

  await page.request.post('/fixture/controller/allow');
  await page.setViewportSize({ width: 1280, height: 800 });
  await page.getByLabel('Appearance').selectOption('light');
  await page.getByRole('button', { name: 'Unblock device', exact: true }).click();
  await page.getByRole('dialog').getByRole('button', { name: 'Unblock device' }).click();
  await expect(page.getByText(/UniFi verified the change/)).toBeVisible();
  await expect(page.getByText('Blocked in UniFi', { exact: true })).toHaveCount(0);
  await expect(page.getByText('Approved', { exact: true })).toBeVisible();
  await page.screenshot({ path: testInfo.outputPath('04-verified-recovery-desktop.png'), fullPage: true });
  const response = await page.request.post('/fixture/controller/allow');
  const state = await response.json();
  expect(state.users['02:00:00:00:00:03'].blocked).toBeUndefined();
  expect(state.wlans['Workshop / IoT'].mac_filter_list).toEqual(['02:00:00:00:00:04']);
  expect(state.wlans['Private IoT']).toMatchObject({
    mac_filter_policy: 'allow',
    mac_filter_list: ['02:00:00:00:00:04'],
    mac_filter_enabled: true,
  });
  await page.getByRole('button', { name: 'Access', exact: true }).click();
  await expect(page.getByText('Explicitly allowed', { exact: true })).toBeVisible();
  await page.screenshot({ path: testInfo.outputPath('05-preserved-network-access-desktop.png'), fullPage: true });
  await page.getByRole('link', { name: 'Back to devices' }).click();
  await expect(page.getByText('No devices match')).toBeVisible();
});

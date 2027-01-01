import { expect, test, type Page } from '@playwright/test';

const tablet = '02:00:00:00:00:02';
const speaker = '02:00:00:00:00:01';

async function login(page: Page, path = '/', user = 'operator'): Promise<void> {
  await page.goto(path);
  await page.getByLabel('Username').fill(user);
  await page.getByLabel('Password', { exact: true }).fill('browser-fixture-only');
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
}

function accountMenu(page: Page) {
  return page.getByLabel('Account menu for operator');
}

async function chooseAppearance(page: Page, value: 'system' | 'light' | 'dark'): Promise<void> {
  await page.evaluate(value => localStorage.setItem('netwatch-theme', value), value);
  await page.reload();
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
  await page.getByLabel('Device sections').getByRole('link', { name: 'Activity' }).click();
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

test('mobile account menu is visible and fits a 320px screen', async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 640 });
  await login(page);
  await accountMenu(page).click();
  const menu = page.locator('.account-menu');
  await expect(menu.getByRole('link', { name: 'Settings' })).toBeVisible();
  await expect(menu.getByRole('button', { name: /(Light|Dark) mode/ })).toBeVisible();
  const bounds = await menu.boundingBox();
  expect(bounds!.x).toBeGreaterThanOrEqual(0);
  expect(bounds!.x + bounds!.width).toBeLessThanOrEqual(320);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(320);
});

test('mobile dark mode, review workflow, confirmation and settings bridge', async ({ page }, testInfo) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await login(page);
  await expect(page.getByText('4 of 4 devices')).toBeVisible();
  await chooseAppearance(page, 'dark');
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(390);
  await page.screenshot({ path: testInfo.outputPath('mobile-dark.png'), fullPage: true });
  await page.getByRole('button', { name: /Needs review/ }).click();
  await page.getByRole('link', { name: /Guest tablet/ }).click();
  await page.getByRole('button', { name: 'Block device', exact: true }).click();
  await expect(page.getByRole('dialog')).toBeVisible();
  await expect(page.getByRole('button', { name: 'Cancel' })).toBeFocused();
  await page.keyboard.press('Escape');
  await expect(page.getByRole('dialog')).not.toBeVisible();
  await page.getByRole('button', { name: 'Approve device', exact: true }).click();
  await expect(page.getByLabel('Device type')).toHaveValue('camera');
  await expect(page.getByRole('checkbox', { name: 'Guest lab' })).toBeChecked();
  await page.getByRole('dialog').getByRole('button', { name: 'Approve device' }).click();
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
  await accountMenu(page).click();
  await page.locator('.account-menu').getByRole('link', { name: 'Admin', exact: true }).click();
  await page.getByRole('link', { name: 'Backups' }).click();
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');
  await page.getByRole('button', { name: 'Import database' }).click();
  await expect(page.getByRole('dialog')).toBeVisible();
  await page.getByLabel('Database file').setInputFiles({
    name: 'invalid.db', mimeType: 'application/vnd.sqlite3', buffer: Buffer.from('invalid'),
  });
  await page.getByLabel('Type REPLACE to confirm').fill('wrong');
  await page.getByLabel('Your current password').fill('wrong');
  await page.getByRole('button', { name: 'Import and replace' }).click();
  await expect(page.getByRole('dialog').getByRole('alert')).toHaveText('Type REPLACE to confirm.');
  await page.getByLabel('Type REPLACE to confirm').fill('REPLACE');
  await page.getByRole('button', { name: 'Import and replace' }).click();
  await expect(page.getByRole('dialog').getByRole('alert')).toHaveText('Your current password is not right.');
  await page.getByLabel('Your current password').fill('browser-fixture-only');
  await page.getByRole('button', { name: 'Import and replace' }).click();
  await expect(page.getByRole('dialog').getByRole('alert')).not.toHaveText('Your current password is not right.');
  await page.keyboard.press('Escape');
  await page.getByRole('button', { name: 'Discard changes' }).click();
  await expect(page.getByRole('dialog')).toHaveCount(0);
  const download = page.waitForEvent('download');
  await page.getByRole('link', { name: 'Export database' }).click();
  expect((await download).suggestedFilename()).toMatch(/\.db$/);
});

test('policies save for SSIDs with spaces and slash and survive reload', async ({ page }) => {
  await login(page, '/policies?ssid=Workshop%20%2F%20IoT');
  const workshop = page.getByRole('dialog', { name: 'Edit Workshop' });
  await expect(workshop.getByLabel('VLAN')).toHaveValue('30');
  await workshop.getByLabel('Description').fill('Test policy description');
  await workshop.getByLabel('Automatically block unknown devices').uncheck();
  await workshop.getByRole('button', { name: 'Save' }).click();
  await expect(page.getByText('Policy saved.', { exact: true })).toBeVisible();
  await expect(page.getByText('Allows unknown')).toBeVisible();
  await page.reload();
  await page.getByRole('button', { name: 'Edit Workshop' }).click();
  await expect(workshop.getByLabel('Description')).toHaveValue('Test policy description');
  await expect(workshop.getByLabel('Automatically block unknown devices')).not.toBeChecked();
});

test('session expiry offers sign-in and settings preserve user permissions', async ({ page }) => {
  await login(page, '/settings', 'viewer');
  await expect(page).toHaveURL(/\/settings\/appearance$/);
  await expect(page.getByRole('link', { name: 'Integrations' })).toHaveCount(0);
  await page.goto('/admin/users');
  await expect(page.getByText('Only administrators can open Admin.')).toBeVisible();
  await page.goto('/networks');
  const wired = page.locator('.network-card').filter({ hasText: 'Wired' });
  await expect(wired).not.toHaveAttribute('open', '');
  await wired.locator('summary').click();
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
  await chooseAppearance(page, 'dark');
  await expect(page.locator('.badge.blocked')).toBeVisible();
  await page.screenshot({ path: testInfo.outputPath('01-before-blocked-mobile.png'), fullPage: true });
  await page.getByRole('link', { name: /Studio workstation/ }).click();
  await expect(page.getByText('Approved', { exact: true })).toBeVisible();
  await page.request.post('/fixture/controller/reject-wlan');
  await page.getByRole('button', { name: 'Unblock device', exact: true }).click();
  await expect(page.getByRole('dialog')).toBeVisible();
  await page.screenshot({ path: testInfo.outputPath('02-unblock-confirmation-mobile.png'), fullPage: true });
  await page.getByRole('dialog').getByRole('button', { name: 'Unblock device' }).click();
  await expect(page.getByText(/UniFi did not confirm/)).toBeVisible();
  await expect(page.locator('.badge.blocked')).toBeVisible();
  await page.screenshot({ path: testInfo.outputPath('03-controller-rejection-mobile.png'), fullPage: true });

  await page.request.post('/fixture/controller/allow');
  await page.setViewportSize({ width: 1280, height: 800 });
  await chooseAppearance(page, 'light');
  await page.getByRole('button', { name: 'Unblock device', exact: true }).click();
  await page.getByRole('dialog').getByRole('button', { name: 'Unblock device' }).click();
  await expect(page.getByText(/UniFi verified the change/)).toBeVisible();
  await expect(page.locator('.badge.blocked')).toHaveCount(0);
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
  await page.getByRole('link', { name: 'Access', exact: true }).click();
  await expect(page.getByText('Explicitly allowed', { exact: true })).toBeVisible();
  await page.screenshot({ path: testInfo.outputPath('05-preserved-network-access-desktop.png'), fullPage: true });
  await page.getByRole('link', { name: 'Back to devices' }).click();
  await expect(page.getByText('No devices match')).toBeVisible();
});

test('the account menu works by keyboard and carries the theme to every page', async ({ page }, testInfo) => {
  await login(page);
  const desktopNav = page.getByRole('navigation', { name: 'Main navigation' });
  const menu = page.locator('.account-menu');
  const settingsLink = menu.getByRole('link', { name: 'Settings', exact: true });
  await expect(settingsLink).toHaveCount(0);
  await accountMenu(page).focus();
  await page.keyboard.press('Enter');
  await menu.getByRole('button', { name: 'Dark mode' }).click();
  await expect(menu.getByRole('button', { name: 'Light mode' })).toBeVisible();
  await settingsLink.focus();
  await page.keyboard.press('Escape');
  await expect(accountMenu(page)).toBeFocused();
  await expect(settingsLink).toHaveCount(0);
  await accountMenu(page).click();
  await settingsLink.click();
  await expect(page.getByRole('heading', { name: 'Settings', exact: true })).toBeVisible();
  await accountMenu(page).click();
  await expect(settingsLink).toHaveAttribute('aria-current', 'page');
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');
  await expect(desktopNav.getByRole('link', { name: 'Settings' })).toHaveCount(0);
  await page.goto('/settings/appearance');
  const themes = page.getByRole('radiogroup', { name: 'Theme' });
  await expect(themes.getByRole('radio', { name: 'Dark' })).toBeChecked();
  await themes.getByRole('radio', { name: 'Dark' }).press('ArrowLeft');
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'light');
  await themes.getByRole('radio', { name: 'Dark' }).check();
  await expect(page.locator('link[rel="icon"]')).toHaveAttribute('href', '/static/favicon.svg');
  await expect(page.locator('.brand img')).toHaveAttribute('src', '/static/favicon.svg');
  await page.screenshot({ path: testInfo.outputPath('settings-navy.png') });
  await desktopNav.getByRole('link', { name: 'Devices' }).click();
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');
  await expect(page.getByRole('combobox', { name: 'Status' })).toHaveClass(/nw-select/);
});

test('network cards all start closed and expand independently', async ({ page }, testInfo) => {
  await login(page, '/networks');
  const cards = page.locator('.network-card');
  await expect(cards.first()).toBeVisible();
  await expect(page.locator('.network-card[open]')).toHaveCount(0);
  const workshop = cards.filter({ has: page.getByText('Workshop', { exact: true }) });
  await workshop.locator('summary').first().focus();
  await page.keyboard.press('Enter');
  await expect(workshop.getByRole('link', { name: /Living room speaker/ })).toBeVisible();
  await expect(page.locator('.network-card[open]')).toHaveCount(1);
  const stacked = await cards.evaluateAll(items => {
    const columns = new Map<number, DOMRect[]>();
    for (const item of items) {
      const rect = item.getBoundingClientRect();
      columns.set(rect.x, [...(columns.get(rect.x) ?? []), rect]);
    }
    return columns.size === 2 && [...columns.values()].every(column =>
      column.every((rect, index) => index === 0 || rect.top - column[index - 1].bottom <= 17)
    );
  });
  expect(stacked).toBe(true);
  await page.screenshot({ path: testInfo.outputPath('networks-stacked.png'), fullPage: true });
  await page.reload();
  await expect(cards.first()).toBeVisible();
  await expect(page.locator('.network-card[open]')).toHaveCount(0);
});

test('stat cards replace other filters and selects follow the URL', async ({ page }) => {
  await login(page, '/?status=unapproved&conn=wireless');
  const status = page.getByRole('combobox', { name: 'Status', exact: true });
  const presence = page.getByRole('combobox', { name: 'Presence', exact: true });
  await expect(status).toHaveValue('unapproved');
  await page.getByRole('button', { name: /Online now/ }).click();
  await expect(page).toHaveURL(/\/\?online=online$/);
  await expect(status).toHaveValue('');
  await expect(presence).toHaveValue('online');
  await page.getByRole('button', { name: /Needs review/ }).click();
  await expect(page).toHaveURL(/\/\?status=unapproved$/);
  await expect(presence).toHaveValue('');
  await page.goBack();
  await expect(status).toHaveValue('');
  await expect(presence).toHaveValue('online');
  await page.getByRole('button', { name: 'Clear filters' }).click();
  await expect(presence).toHaveValue('');
  await expect(page.getByText('4 of 4 devices')).toBeVisible();
});

test('remembered devices can be hidden or isolated on both pages', async ({ page }, testInfo) => {
  await login(page);
  const speakerLink = page.getByRole('link', { name: /Living room speaker/ });
  await page.getByRole('button', { name: 'Remember Living room speaker' }).click();
  await expect(page.getByRole('button', { name: 'Remember Living room speaker' })).toHaveAttribute('aria-pressed', 'true');
  const filter = page.getByRole('combobox', { name: 'Remembered', exact: true });
  await filter.selectOption('hide');
  await expect(speakerLink).toHaveCount(0);
  await expect(page.getByText('3 of 4 devices')).toBeVisible();
  await page.screenshot({ path: testInfo.outputPath('devices-hide-remembered.png'), fullPage: true });
  await page.goto('/networks?remembered=hide');
  await expect(filter).toHaveValue('hide');
  const workshop = page.locator('.network-card').filter({ has: page.getByText('Workshop', { exact: true }) });
  await expect(workshop.getByText('0 online')).toBeVisible();
  await filter.selectOption('only');
  await expect(workshop.getByText('1 online')).toBeVisible();
  await filter.selectOption('');
  const other = page.locator('.network-card').filter({ hasText: 'Other networks' });
  await other.locator('summary').click();
  await expect(other.getByRole('link', { name: /Guest tablet/ })).toBeVisible();
  await workshop.locator('summary').first().click();
  await page.screenshot({ path: testInfo.outputPath('networks-remember.png'), fullPage: true });
  await workshop.getByRole('button', { name: 'Remember Living room speaker' }).click();
  await expect(workshop.getByRole('button', { name: /Remember all online/ })).toBeVisible();
});

test('verify reports what UniFi says is blocked', async ({ page }) => {
  await login(page);
  await page.getByRole('button', { name: 'Verify with UniFi' }).click();
  await expect(page.getByText(/UniFi reports \d+ blocked devices?\./)).toBeVisible();
});

test('older activity loads a page at a time, and the server filters events', async ({ page }) => {
  await login(page, '/history');
  const rows = page.locator('.activity-row');
  await expect(rows).toHaveCount(200);
  await page.getByRole('button', { name: 'Show older' }).click();
  // The other tests add some of their own.
  await expect.poll(() => rows.count()).toBeGreaterThan(211);
  await expect(page.getByRole('button', { name: 'Show older' })).toHaveCount(0);
  await page.goto('/mqtt');
  await expect(rows).toHaveCount(200);
  await page.getByRole('button', { name: 'Show older' }).click();
  await expect.poll(() => rows.count()).toBeGreaterThan(210);
  await page.getByRole('searchbox').fill('guest tab');
  await expect(rows.filter({ hasNotText: 'Guest tablet' })).toHaveCount(0);
  await expect(rows.first()).toBeVisible();
  await expect(page).toHaveURL(/q=guest\+tab/);
  await page.getByRole('searchbox').fill('nothing like it');
  await expect(page.getByText('No matching events')).toBeVisible();
  await page.getByRole('button', { name: 'Clear filters' }).click();
  await expect(rows).toHaveCount(200);
  await page.getByRole('combobox', { name: 'Event', exact: true }).selectOption('policy_violation');
  await expect(rows.filter({ hasNotText: 'Policy violation' })).toHaveCount(0);
  await expect(rows.first()).toBeVisible();
  await page.goBack();
  await expect(rows).toHaveCount(200);
});

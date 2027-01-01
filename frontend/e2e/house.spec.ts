import { AxeBuilder } from '@axe-core/playwright';
import { expect, test, type Page } from '@playwright/test';

const PASSWORD = 'browser-fixture-only';

async function signIn(page: Page, path: string, user = 'operator'): Promise<void> {
  await page.goto(path);
  await page.getByLabel('Username').fill(user);
  await page.getByLabel('Password', { exact: true }).fill(PASSWORD);
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
  await page.waitForURL(url => url.pathname !== '/login');
  await expect(page.locator('h1')).toBeVisible();
}

/** What no page may do: scroll sideways, show tiny text, or offer controls too small to hit. */
async function layoutProblems(page: Page): Promise<string[]> {
  return page.evaluate(() => {
    const problems: string[] = [];
    const root = document.documentElement;
    if (root.scrollWidth > root.clientWidth) problems.push(`scrolls sideways by ${root.scrollWidth - root.clientWidth}px`);
    for (const element of document.querySelectorAll<HTMLElement>('body *')) {
      if (!element.checkVisibility() || element.closest('.sr-only, .skip')) continue;
      const name = `${element.tagName} "${element.textContent!.trim().slice(0, 30)}"`;
      const ownText = [...element.childNodes].some(node => node.nodeType === 3 && node.textContent!.trim());
      if (ownText && parseFloat(getComputedStyle(element).fontSize) < 13) problems.push('small text: ' + name);
      if (innerWidth < 600 && element.matches('button:not(.switch), .button, select, input:not([type=checkbox], [type=range], [type=hidden]), summary')
        && element.getBoundingClientRect().height < 43.5) problems.push('small target: ' + name);
    }
    return problems;
  });
}

/** What axe finds wrong for people who use a screen reader, a keyboard or need contrast. */
async function accessProblems(page: Page): Promise<string[]> {
  const { violations } = await new AxeBuilder({ page }).analyze();
  return violations.flatMap(found => found.nodes.map(node => `${found.id}: ${node.target.join(' ')} ${node.failureSummary}`));
}

const pages = [
  '/', '/networks', '/policies', '/history', '/mqtt', '/device/02:00:00:00:00:01', '/device/02:00:00:00:00:01?tab=access',
  '/settings/protection', '/settings/integrations', '/settings/appearance', '/settings/account', '/settings/data',
  '/admin/users', '/admin/sign-in', '/admin/logs', '/admin/backups',
];

for (const width of [390, 1280]) for (const theme of ['light', 'dark'] as const) {
  test(`every page fits at ${width}px in ${theme}`, async ({ page }, testInfo) => {
    const errors: string[] = [];
    page.on('pageerror', error => errors.push(String(error)));
    page.on('console', message => { if (message.type() === 'error') errors.push(message.text()); });
    await page.emulateMedia({ colorScheme: theme });
    await page.setViewportSize({ width, height: 844 });
    await page.goto('/login');
    expect(await layoutProblems(page)).toEqual([]);
    expect.soft(await accessProblems(page), '/login').toEqual([]);
    await page.screenshot({ path: testInfo.outputPath('login.png') });
    await signIn(page, '/login');
    for (const path of pages) {
      await page.goto(path);
      await expect(page.locator('h1')).toBeVisible();
      await expect(page.getByText(/^Loading/)).toHaveCount(0);
      expect(await layoutProblems(page), path).toEqual([]);
      expect.soft(await accessProblems(page), path).toEqual([]);
      await page.screenshot({ path: testInfo.outputPath(path.replace(/\W+/g, '_') + '.png') });
    }
    const forms: [string, string][] = [
      ['/device/02:00:00:00:00:04', 'Approve device'], ['/policies', 'Add policy'], ['/settings/integrations', 'Edit UniFi'],
      ['/settings/account', 'Edit profile'], ['/settings/account', 'Change picture'], ['/admin/sign-in', 'Edit sessions'], ['/admin/users', 'Edit Jamie'], ['/admin/sign-in', 'Add provider'],
      ['/device/02:00:00:00:00:01', 'Block device'], ['/admin/users', 'Invite'],
    ];
    for (const [path, button] of forms) {
      await page.goto(path);
      await page.getByRole('button', { name: button }).click();
      const dialog = page.getByRole('dialog');
      await expect(dialog).toBeVisible();
      const box = (await dialog.boundingBox())!;
      expect(box.x, button).toBeGreaterThanOrEqual(12);
      expect(box.x + box.width).toBeLessThanOrEqual(width - 12);
      expect(await layoutProblems(page), button).toEqual([]);
      expect.soft(await accessProblems(page), button).toEqual([]);
      await page.screenshot({ path: testInfo.outputPath('form_' + button.replace(/\W+/g, '_') + '.png') });
      await page.keyboard.press('Escape');
      await expect(dialog).toHaveCount(0);
    }
    expect(errors).toEqual([]);
  });
}

test('the account menu shows who, where to go and the version', async ({ page }) => {
  await signIn(page, '/');
  await page.getByLabel('Account menu for operator').click();
  const menu = page.locator('.account-menu');
  await expect(menu).toHaveText(/^\s*(Light|Dark) mode\s*Settings\s*Admin\s*Sign out\s*GitHub\s*dev\s*$/);
  await expect(menu.getByRole('link', { name: 'Netwatch on GitHub' })).toHaveAttribute('href', 'https://github.com/dodgerbluee/netwatch');
  await expect(menu.getByRole('link', { name: 'Version dev, release notes' })).toHaveAttribute('href', 'https://github.com/dodgerbluee/netwatch/releases');
  await menu.getByRole('button', { name: 'Sign out' }).click();
  await expect(page).toHaveURL(/\/login$/);
  await page.goto('/');
  await expect(page).toHaveURL(/\/login/);
});

test('a policy can be added, edited and deleted, and focus comes back', async ({ page }) => {
  await signIn(page, '/policies');
  const add = page.getByRole('button', { name: 'Add policy' });
  await add.click();
  const dialog = page.getByRole('dialog');
  await expect(dialog.getByLabel('Network name (SSID)')).toBeFocused();
  await dialog.getByLabel('Network name (SSID)').fill('Workshop / IoT');
  await dialog.getByRole('button', { name: 'Add policy' }).click();
  await expect(dialog.getByRole('alert')).toHaveText('That network already has a policy.');
  await expect(dialog.getByLabel('Network name (SSID)')).toHaveValue('Workshop / IoT');
  await dialog.getByLabel('Network name (SSID)').fill('Garden');
  await dialog.getByRole('button', { name: 'Add policy' }).click();
  await expect(dialog).toHaveCount(0);
  await expect(add).toBeFocused();

  const edit = page.getByRole('button', { name: 'Edit Garden' });
  await edit.click();
  await dialog.getByLabel('Description').fill('Outside');
  await dialog.getByRole('button', { name: 'Save' }).click();
  await expect(dialog).toHaveCount(0);
  await expect(page.getByText('Garden', { exact: true })).toBeVisible();
  await expect(page.getByText('Outside')).toBeVisible();
  await expect(edit).toBeFocused();

  await edit.click();
  await dialog.getByRole('button', { name: 'Delete policy' }).click();
  await page.getByRole('dialog', { name: 'Delete Garden?' }).getByRole('button', { name: 'Delete policy' }).click();
  await expect(edit).toHaveCount(0);
  await expect(page.getByRole('dialog')).toHaveCount(0);
});

test('someone who is not an admin sees policies but cannot change them', async ({ page }) => {
  await signIn(page, '/policies?ssid=Workshop%20%2F%20IoT', 'viewer');
  await expect(page.getByText('Workshop', { exact: true })).toBeVisible();
  await expect(page.getByRole('dialog')).toHaveCount(0);
  await expect(page.getByRole('button', { name: /policy|Edit/ })).toHaveCount(0);
});

test('with no policies the empty list offers one, and enforcement warns', async ({ page }) => {
  await page.route('**/api/ui/inventory', async route => {
    const response = await route.fetch();
    await route.fulfill({ response, json: { ...await response.json(), policies: [] } });
  });
  await page.route('**/api/ui/session', async route => {
    const response = await route.fetch();
    await route.fulfill({ response, json: { ...await response.json(), policies: 0, enforcement: true } });
  });
  await signIn(page, '/policies');
  await expect(page.getByRole('heading', { name: 'No policies yet' })).toBeVisible();
  await page.getByRole('button', { name: 'Add policy' }).click();
  await expect(page.getByRole('dialog', { name: 'Add policy' })).toBeVisible();
  await page.keyboard.press('Escape');
  await page.goto('/settings/protection');
  await expect(page.getByText('Enforcement is on, but there are no policies.')).toBeVisible();
});

test('an invite link lets one person join', async ({ page, browser }) => {
  await signIn(page, '/admin/users');
  await page.getByRole('button', { name: 'Invite', exact: true }).click();
  await page.getByLabel('Who is it for?').fill('Casey');
  await page.getByRole('button', { name: 'Create link' }).click();
  const link = await page.getByRole('dialog', { name: 'Your invite link' }).getByLabel('Link').inputValue();
  await page.keyboard.press('Escape');
  await expect(page.getByRole('button', { name: 'Cancel invite Casey' })).toBeVisible();
  await expect(page.getByText('Made by Alex.')).toBeVisible();

  const guest = await (await browser.newContext({ viewport: { width: 390, height: 844 } })).newPage();
  await guest.goto(link);
  expect(await layoutProblems(guest)).toEqual([]);
  await guest.getByLabel('Username').fill('casey');
  await guest.getByLabel('Password', { exact: true }).fill('an-invented-password');
  await guest.getByLabel('Confirm password').fill('an-invented-password');
  await guest.getByRole('button', { name: 'Create account' }).click();
  await expect(guest.getByRole('heading', { name: 'Devices' })).toBeVisible();
  await guest.goto(link);
  await expect(guest.getByRole('heading', { name: 'This invite does not work' })).toBeVisible();

  await page.reload();
  await expect(page.getByRole('button', { name: 'Edit casey' })).toBeVisible();
  await expect(page.getByRole('button', { name: 'Cancel invite Casey' })).toHaveCount(0);
});

for (const width of [390, 1280]) test(`without a password Settings gives advice, not forms, at ${width}px`, async ({ page }, testInfo) => {
  await page.setViewportSize({ width, height: 844 });
  await page.route('**/api/ui/session', async route => {
    const response = await route.fetch();
    const session = await response.json();
    await route.fulfill({ response, json: { ...session, user: { ...session.user, has_password: false, connections: [
      { name: 'home', display_name: 'Home login', enabled: true, connected_at: null, last_used_at: null }] } } });
  });
  await signIn(page, '/settings/account', 'viewer');
  const advice = page.getByText('ask an administrator to set one under Admin > Users');
  await expect(advice).toBeVisible();
  await expect(page.getByRole('button', { name: /password|connect/i })).toHaveCount(0);
  expect(await layoutProblems(page)).toEqual([]);
  await page.screenshot({ path: testInfo.outputPath('account.png') });

  await page.getByRole('button', { name: 'Edit profile' }).click();
  const dialog = page.getByRole('dialog');
  await expect(dialog.getByLabel('Username')).toHaveCount(0);
  await expect(dialog.getByLabel('Email')).toHaveCount(0);
  await expect(dialog.getByText('netwatch reset-password viewer')).toBeVisible();
  expect(await layoutProblems(page)).toEqual([]);
  await page.screenshot({ path: testInfo.outputPath('profile.png') });
  await dialog.getByLabel('Name', { exact: true }).fill('Jamie');
  await dialog.getByRole('button', { name: 'Save' }).click();
  await expect(page.getByText('Saved.')).toBeVisible();

  await page.goto('/settings/data');
  await expect(advice).toBeVisible();
  await expect(page.getByRole('button', { name: 'Delete account' })).toHaveCount(0);
  expect(await layoutProblems(page)).toEqual([]);
  await page.screenshot({ path: testInfo.outputPath('data.png') });
});

test('Admin shows who cannot sign in and deletes old copies', async ({ page }) => {
  await signIn(page, '/admin/users');
  const row = page.getByRole('button', { name: 'Edit sam' });
  await expect(row.getByText('Cannot sign in')).toBeVisible();
  await row.click();
  await expect(page.getByRole('dialog').getByText('Set a password so this person can sign in.')).toBeVisible();
  await page.goto('/admin/backups');
  const remove = page.getByRole('button', { name: /^Delete netwatch-schema0/ });
  await remove.click();
  await page.getByRole('dialog').getByRole('button', { name: 'Delete copy' }).click();
  await expect(remove).toHaveCount(0);
});

test('unsaved edits are kept until someone discards them', async ({ page }) => {
  await signIn(page, '/device/02:00:00:00:00:01');
  await page.getByLabel('Device sections').getByRole('link', { name: 'Activity' }).click();
  await page.getByLabel('Device sections').getByRole('link', { name: 'Overview' }).click();
  await page.getByRole('button', { name: 'Edit name and owner' }).click();
  const form = page.getByRole('dialog', { name: 'Edit Living room speaker' });
  const question = page.getByRole('dialog', { name: 'Discard changes?' });
  await form.getByLabel('Owner').fill('Robin');
  await page.mouse.click(3, 3);
  await expect(question).toBeVisible();
  await question.getByRole('button', { name: 'Keep editing' }).click();
  await expect(form.getByLabel('Owner')).toHaveValue('Robin');
  await page.evaluate(() => history.back());
  await expect(question).toBeVisible();
  // Playwright waits for the Back it saw start, which the page has already undone.
  await question.getByRole('button', { name: 'Keep editing' }).dispatchEvent('click');
  await expect(form.getByLabel('Owner')).toHaveValue('Robin');
  await page.keyboard.press('Escape');
  await question.getByRole('button', { name: 'Discard changes' }).click();
  await expect(form).toHaveCount(0);
  await expect(page.getByRole('button', { name: 'Edit name and owner' })).toBeFocused();
  // Leaving the site asks too.
  await page.getByRole('button', { name: 'Edit name and owner' }).click();
  await form.getByLabel('Owner').fill('Robin');
  const asked = page.waitForEvent('dialog');
  const reload = page.reload().catch(() => {});
  await (await asked).accept();
  await reload;
  await expect(page.getByRole('heading', { name: 'Living room speaker' })).toBeVisible();
});

test('an admin can add, edit and delete a person', async ({ page }) => {
  await signIn(page, '/admin');
  await expect(page).toHaveURL(/\/admin\/users$/);
  await page.getByRole('button', { name: 'Add user' }).click();
  const dialog = page.getByRole('dialog');
  await dialog.getByLabel('Username').fill('robin');
  await dialog.getByLabel('Password').fill('an-invented-password');
  await dialog.getByRole('button', { name: 'Add user' }).click();
  await page.getByRole('button', { name: 'Edit robin' }).click();
  await dialog.getByLabel('Name', { exact: true }).fill('Robin');
  await dialog.getByLabel('Disabled').check();
  await dialog.getByRole('button', { name: 'Save' }).click();
  const row = page.getByRole('button', { name: 'Edit Robin' });
  await expect(row.getByText('Disabled')).toBeVisible();
  await row.click();
  await dialog.getByRole('button', { name: 'Delete user' }).click();
  await page.getByRole('dialog', { name: 'Delete Robin?' }).getByRole('button', { name: 'Delete user' }).click();
  await expect(row).toHaveCount(0);
  await page.reload();
  await expect(page.getByRole('button', { name: 'Edit Jamie' })).toBeVisible();
  await expect(row).toHaveCount(0);
});

test('profile, picture and password can be changed', async ({ page }) => {
  await signIn(page, '/settings/account', 'viewer');
  await page.reload();
  await expect(page).toHaveURL(/\/settings\/account$/);
  const dialog = page.getByRole('dialog');
  await page.getByRole('button', { name: 'Edit profile' }).click();
  await dialog.getByLabel('Email').fill('jamie@example.com');
  await dialog.getByRole('button', { name: 'Save' }).click();
  await expect(dialog.getByRole('alert')).toBeVisible();
  // A refused save keeps everything typed.
  await dialog.getByLabel('Current password').fill(PASSWORD);
  await dialog.getByRole('button', { name: 'Save' }).click();
  await expect(page.getByText('jamie@example.com')).toBeVisible();
  await page.getByRole('button', { name: 'Change picture' }).click();
  await dialog.getByLabel('Picture', { exact: true }).setInputFiles('../src/netwatch/web/static/icons/netwatch-180.png');
  await dialog.getByLabel('Zoom').fill('2');
  await dialog.getByRole('button', { name: 'Save' }).click();
  await expect(page.locator('.account nw-avatar img')).toBeVisible();
  await page.getByRole('button', { name: 'Change picture' }).click();
  await dialog.getByLabel('Remove picture').check();
  await dialog.getByRole('button', { name: 'Save' }).click();
  await expect(page.locator('.account nw-avatar img')).toHaveCount(0);

  await page.getByRole('button', { name: 'Change password' }).click();
  await dialog.getByLabel('Current password').fill(PASSWORD);
  await dialog.getByLabel('New password', { exact: true }).fill('an-invented-password');
  await dialog.getByLabel('New password again').fill('something-different');
  await dialog.getByRole('button', { name: 'Change password' }).click();
  await expect(dialog.getByRole('alert')).toHaveText('The new passwords do not match.');
  await dialog.getByLabel('New password again').fill('an-invented-password');
  await dialog.getByRole('button', { name: 'Change password' }).click();
  await expect(page.getByText('Password changed.')).toBeVisible();
});

test('integrations are tested before saving and never show the password', async ({ page }) => {
  await signIn(page, '/settings/integrations');
  await page.getByRole('button', { name: 'Set up MQTT' }).click();
  const dialog = page.getByRole('dialog');
  await dialog.getByLabel('Broker address').fill('127.0.0.1');
  await dialog.getByLabel('Port').fill('1');
  await dialog.getByRole('button', { name: 'Test connection' }).click();
  await expect(dialog.getByRole('alert')).toBeVisible();
  await expect(dialog.getByLabel('Broker address')).toHaveValue('127.0.0.1');
  await dialog.getByRole('button', { name: 'Save' }).click();
  await expect(page.getByRole('button', { name: 'Edit MQTT' })).toBeVisible();
  await page.getByRole('button', { name: 'Remove MQTT' }).click();
  await dialog.getByRole('button', { name: 'Remove' }).click();
  await expect(page.getByRole('button', { name: 'Set up MQTT' })).toBeVisible();
  await page.getByRole('button', { name: 'Edit UniFi' }).click();
  await expect(dialog.getByLabel('Password')).toHaveValue('');
});

test('enforcement asks first', async ({ page }) => {
  await signIn(page, '/settings/protection');
  const control = page.getByRole('switch', { name: 'Enforcement' });
  await expect(control).toHaveAttribute('aria-checked', 'false');
  await control.click();
  await page.getByRole('dialog').getByRole('button', { name: 'Turn on' }).click();
  await expect(control).toHaveAttribute('aria-checked', 'true');
  await control.click();
  await page.getByRole('dialog').getByRole('button', { name: 'Turn off' }).click();
  await expect(control).toHaveAttribute('aria-checked', 'false');
});

for (const width of [390, 1280]) test(`making an admin asks for your own password at ${width}px`, async ({ page }, testInfo) => {
  await page.setViewportSize({ width, height: 844 });
  await signIn(page, '/admin/users');
  const dialog = page.getByRole('dialog');
  const mine = dialog.getByLabel('Your current password');
  const shot = async (name: string) => {
    expect(await layoutProblems(page)).toEqual([]);
    await mine.or(dialog.getByText('you have none')).scrollIntoViewIfNeeded();
    await page.screenshot({ path: testInfo.outputPath(name + '.png') });
  };

  // An invite: only the admin kind asks.
  await page.getByRole('button', { name: 'Invite', exact: true }).click();
  await expect(mine).toHaveCount(0);
  await dialog.getByLabel('Instance admin').check();
  await mine.fill('wrong');
  await dialog.getByRole('button', { name: 'Create link' }).click();
  await expect(dialog.getByRole('alert')).toHaveText('Your current password is not right.');
  await shot('invite');
  await mine.fill(PASSWORD);
  await dialog.getByRole('button', { name: 'Create link' }).click();
  await expect(page.getByRole('dialog', { name: 'Your invite link' })).toBeVisible();
  await page.keyboard.press('Escape');
  await page.getByRole('button', { name: /^Cancel invite/ }).first().click();
  await dialog.getByRole('button', { name: 'Cancel invite' }).click();
  await expect(dialog).toHaveCount(0);

  // A new admin, then another password for them.
  const name = 'boss' + width;
  await page.getByRole('button', { name: 'Add user' }).click();
  await dialog.getByLabel('Username').fill(name);
  await dialog.getByLabel('Password', { exact: true }).fill('an-invented-password');
  await expect(mine).toHaveCount(0);
  await dialog.getByLabel('Instance admin').check();
  await mine.fill('wrong');
  await dialog.getByRole('button', { name: 'Add user' }).click();
  await expect(dialog.getByRole('alert')).toHaveText('Your current password is not right.');
  await shot('add');
  await mine.fill(PASSWORD);
  await dialog.getByRole('button', { name: 'Add user' }).click();
  const row = page.getByRole('button', { name: 'Edit ' + name });
  await expect(row.getByText('Instance admin')).toBeVisible();
  await row.click();
  await expect(mine).toHaveCount(0);
  await dialog.getByLabel('New password').fill('another-invented-one');
  await mine.fill(PASSWORD);
  await shot('reset');
  await dialog.getByRole('button', { name: 'Save' }).click();
  await expect(dialog).toHaveCount(0);

  // Demoting asks nothing, promoting does.
  await row.click();
  await dialog.getByLabel('Instance admin').uncheck();
  await expect(mine).toHaveCount(0);
  await dialog.getByRole('button', { name: 'Save' }).click();
  await expect(row.getByText('Instance admin')).toHaveCount(0);
  await row.click();
  await dialog.getByLabel('Instance admin').check();
  await mine.fill(PASSWORD);
  await shot('promote');
  await dialog.getByRole('button', { name: 'Save' }).click();
  await expect(row.getByText('Instance admin')).toBeVisible();
  await row.click();
  await dialog.getByRole('button', { name: 'Delete user' }).click();
  await page.getByRole('dialog', { name: `Delete ${name}?` }).getByRole('button', { name: 'Delete user' }).click();
  await expect(row).toHaveCount(0);

  // Adding a provider always asks. Changing one asks only when it lets someone in.
  await page.goto('/admin/sign-in');
  await page.getByRole('button', { name: 'Add provider' }).click();
  await expect(mine).toBeVisible();
  await expect(dialog.getByRole('switch', { name: 'Create accounts' })).not.toBeChecked();
  await expect(dialog.getByRole('switch', { name: 'On', exact: true })).toBeChecked();
  // On a small screen the form scrolls, and nothing ends up under the buttons.
  await page.setViewportSize({ width, height: 600 });
  const hint = dialog.getByText('Needed to add a provider');
  await hint.scrollIntoViewIfNeeded();
  await expect(hint).toBeInViewport({ ratio: 1 });
  const buttons = await dialog.getByRole('button', { name: 'Cancel' }).boundingBox();
  expect((await hint.boundingBox())!.y + 13).toBeLessThan(buttons!.y);
  await shot('provider');
  await page.setViewportSize({ width, height: 844 });
  const label = 'Invented ' + width;
  await dialog.getByLabel('Name on the button').fill(label);
  await dialog.getByLabel('Address', { exact: true }).fill('https://id.example.com');
  await dialog.getByLabel('Client ID').fill('netwatch');
  await dialog.getByLabel('Client secret').fill('invented-secret');
  await mine.fill('wrong');
  await dialog.getByRole('button', { name: 'Add provider' }).click();
  await expect(dialog.getByRole('alert')).toHaveText('Your current password is not right.');
  await mine.fill(PASSWORD);
  await dialog.getByRole('button', { name: 'Add provider' }).click();
  await expect(dialog).toHaveCount(0);
  await page.getByRole('button', { name: 'Edit ' + label }).click();
  await dialog.getByLabel('Name on the button').fill(label + ' again');
  await dialog.getByRole('switch', { name: 'On', exact: true }).uncheck();
  await expect(mine).toHaveCount(0);
  await dialog.getByRole('button', { name: 'Save' }).click();
  await expect(dialog).toHaveCount(0);
  await page.getByRole('button', { name: `Edit ${label} again` }).click();
  await dialog.getByRole('switch', { name: 'On', exact: true }).check();
  await mine.fill(PASSWORD);
  await expect(dialog.getByText('Needed to turn a provider on')).toBeVisible();
  await shot('provider-edit');
  await dialog.getByRole('button', { name: 'Save' }).click();
  await expect(dialog).toHaveCount(0);
  await page.getByRole('button', { name: `Remove ${label} again` }).click();
  await dialog.getByRole('button', { name: 'Remove' }).click();
  await expect(page.getByText('Add an OpenID Connect provider, such as Authentik')).toBeVisible();

  await page.goto('/admin/backups');
  await page.getByRole('button', { name: 'Import database' }).click();
  await expect(mine).toBeVisible();
  await shot('import');
});

for (const width of [390, 1280]) test(`the provider popup gives the callback address and tests beside its button at ${width}px`, async ({ page, context }) => {
  await context.grantPermissions(['clipboard-read', 'clipboard-write']);
  await page.setViewportSize({ width, height: 844 });
  await signIn(page, '/admin/sign-in');
  await page.getByRole('button', { name: 'Add provider' }).click();
  const dialog = page.getByRole('dialog');
  await expect(dialog.getByRole('heading', { level: 3 })).toHaveText(['Set up at your provider', 'Bring back from your provider', 'Finish here']);
  expect(await dialog.locator('.modal-body').evaluate(body => [body.scrollTop, body.scrollWidth - body.clientWidth])).toEqual([0, 0]);

  const address = new URL('/auth/oidc/callback', page.url()).href;
  await expect(dialog.getByText(address, { exact: true })).toBeVisible();
  const button = dialog.getByRole('button', { name: 'Copy callback address' });
  await button.click();
  await expect(button).toHaveText('Copied');
  expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(address);
  await expect(button).toHaveText('Copy');
  await page.evaluate(() => { navigator.clipboard.writeText = () => Promise.reject(new Error('denied')); });
  await button.click();
  await expect(dialog.getByText('Could not copy. Select the address and copy it yourself.')).toBeVisible();

  // The result stands beside Test, until something changes.
  const test = dialog.getByRole('button', { name: 'Test', exact: true });
  await expect(test).toBeDisabled();
  const field = dialog.getByLabel('Address', { exact: true });
  await field.fill('ftp://id.example.com');
  await test.click();
  await expect(dialog.getByText('The address must start with http:// or https://.')).toBeVisible();
  await expect(dialog.getByRole('alert')).toHaveCount(0);
  await field.fill('http://127.0.0.1:' + (Number(new URL(page.url()).port) + 1));
  await expect(dialog.getByText('Tries these settings without saving')).toBeVisible();
  const more = 'The address works. Enter the client ID and secret to check those too.';
  await test.click();
  await expect(dialog.getByText(more)).toBeVisible();
  await dialog.getByLabel('Client ID').fill('netwatch');
  await dialog.getByLabel('Client secret').fill('wrong');
  await test.click();
  await expect(dialog.getByText('The provider does not accept this client ID and secret (invalid_client)')).toBeVisible();
  await dialog.getByLabel('Client secret').fill('invented-secret');
  await test.click();
  await expect(dialog.locator('.badge.good', { hasText: 'It works' })).toBeVisible();

  // The saved secret is tried while the address and client stay the same, here and in the row.
  const label = 'Tested ' + width;
  await dialog.getByLabel('Name on the button').fill(label);
  await dialog.getByLabel('Your current password').fill(PASSWORD);
  await dialog.getByRole('button', { name: 'Add provider' }).click();
  await expect(dialog).toHaveCount(0);
  await page.getByRole('button', { name: 'Test ' + label }).click();
  await expect(page.getByText(label + ' works')).toBeVisible();
  await page.getByRole('button', { name: 'Edit ' + label }).click();
  await test.click();
  await expect(dialog.locator('.badge.good', { hasText: 'It works' })).toBeVisible();
  await dialog.getByLabel('Client ID').fill('other');
  await test.click();
  await expect(dialog.getByText(more)).toBeVisible();
  await page.keyboard.press('Escape');
  await page.getByRole('dialog', { name: 'Discard changes?' }).getByRole('button', { name: 'Discard changes' }).click();
  await page.getByRole('button', { name: 'Remove ' + label }).click();
  await dialog.getByRole('button', { name: 'Remove' }).click();
  await expect(page.getByText('Add an OpenID Connect provider, such as Authentik')).toBeVisible();
});

test('an admin without a password is told who can set one', async ({ page }, testInfo) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.route('**/api/ui/session', async route => {
    const response = await route.fetch();
    const session = await response.json();
    await route.fulfill({ response, json: { ...session, user: { ...session.user, has_password: false } } });
  });
  await signIn(page, '/admin/users');
  await page.getByRole('button', { name: 'Invite', exact: true }).click();
  const dialog = page.getByRole('dialog');
  await dialog.getByLabel('Instance admin').check();
  await expect(dialog.getByText('Ask another administrator to set one')).toBeVisible();
  await expect(dialog.getByLabel('Your current password')).toHaveCount(0);
  expect(await layoutProblems(page)).toEqual([]);
  await page.screenshot({ path: testInfo.outputPath('advice.png') });
});

test('the log says which messages it has none of, and Sign-in who can create accounts', async ({ page }) => {
  await page.route('**/api/ui/admin/logs?*', route => route.fulfill({ json: [] }));
  await signIn(page, '/admin/logs');
  await expect(page.getByText('Nothing since Netwatch started.')).toBeVisible();
  await page.getByRole('combobox', { name: 'Show' }).selectOption('error');
  await expect(page.getByText('No errors since Netwatch started.')).toBeVisible();
  await page.goto('/admin/sign-in');
  await expect(page.getByText(/^Administrators, and people with an invite\./)).toBeVisible();
});

test('a page name stays on one line next to several buttons on a phone', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await signIn(page, '/networks');
  const title = page.locator('h1');
  const lineHeight = await title.evaluate(element => parseFloat(getComputedStyle(element).lineHeight) || 1.5 * parseFloat(getComputedStyle(element).fontSize));
  expect((await title.boundingBox())!.height).toBeLessThan(1.5 * lineHeight);
});
